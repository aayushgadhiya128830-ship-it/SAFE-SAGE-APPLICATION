package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.security.AppLock;
import com.safesage.user.security.TrustedContacts;
import com.safesage.user.utils.ScamLibrary;

import org.junit.Test;

import java.util.List;

public class ContentTest {

    @Test
    public void scamLibraryEntriesAreComplete() {
        List<ScamLibrary.Entry> all = ScamLibrary.all();
        assertTrue(all.size() >= 15);
        for (ScamLibrary.Entry e : all) {
            assertTrue(e.title.length() > 3);
            assertTrue(e.flags.length >= 3);
            assertTrue(e.actions.length >= 3);
            assertTrue(e.fullText().contains("1930"));
        }
    }

    @Test
    public void pinValidation() {
        assertTrue(AppLock.isValidPin("1234"));
        assertTrue(AppLock.isValidPin("123456"));
        assertFalse(AppLock.isValidPin("123"));
        assertFalse(AppLock.isValidPin("1234567"));
        assertFalse(AppLock.isValidPin("12a4"));
        assertFalse(AppLock.isValidPin(null));
    }

    @Test
    public void trustedContactNumberValidation() {
        assertTrue(TrustedContacts.isValidNumber("+91 98765-43210"));
        assertTrue(TrustedContacts.isValidNumber("9876543210"));
        assertFalse(TrustedContacts.isValidNumber("12"));
        assertFalse(TrustedContacts.isValidNumber("abc12345678"));
        assertFalse(TrustedContacts.isValidNumber(null));
    }
}
