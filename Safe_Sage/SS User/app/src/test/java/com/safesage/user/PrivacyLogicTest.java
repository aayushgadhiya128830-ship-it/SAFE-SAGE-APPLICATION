package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.security.RemoteApps;
import com.safesage.user.utils.Consent;

import org.junit.Test;

import java.util.HashSet;

public class PrivacyLogicTest {
    @Test
    public void consentCountsOnlyForTheDisclosureVersionTheUserAgreedTo() {
        assertFalse(Consent.isGranted(0, 1));        // never answered
        assertTrue(Consent.isGranted(1, 1));
        assertTrue(Consent.isGranted(2, 1));         // agreed to a later wording
        assertFalse(Consent.isGranted(1, 2));        // the disclosure changed: ask again
        assertFalse(Consent.isGranted(-1, 1));
    }

    @Test
    public void remoteAppListIsCleanAndHasNoDuplicates() {
        assertEquals(RemoteApps.LIST.size(), new HashSet<>(RemoteApps.LIST).size());
        for (String p : RemoteApps.LIST) assertTrue(p, p.matches("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+"));
        assertTrue(RemoteApps.LIST.contains("com.anydesk.anydeskandroid"));
    }
}
