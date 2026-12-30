package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.risk.LinkIntel;
import com.safesage.user.risk.RiskEngine;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;
import com.safesage.user.security.AppLock;

import org.junit.After;
import org.junit.Test;

import java.util.ArrayList;

public class VerdictAndChecksTest {

    @After
    public void reset() {
        RiskLevel.resetDefaults();
        RiskEngine.setRemotePatterns(new ArrayList<String[]>());
    }

    @Test
    public void cleanMessageIsNoIndicatorsNeverSafe() {
        RiskResult r = RiskEngine.analyzeText("Lunch at 1 tomorrow?");
        assertEquals(RiskResult.Verdict.NO_INDICATORS, r.verdict);
        assertFalse(r.verdict.label.toLowerCase().contains("safe"));
        assertTrue(r.explanation.toLowerCase().contains("not"));
        assertFalse(r.checksSkipped.isEmpty());      // the limits are always listed
        assertFalse(r.checksRun.isEmpty());
    }

    @Test
    public void unknownUrlWithOnlyStaticChecksIsInconclusive() {
        RiskResult r = RiskEngine.analyzeUrl("https://some-unknown-site.example/page");
        assertEquals(RiskResult.Verdict.INCONCLUSIVE, r.verdict);
        boolean mentionsNetwork = false;
        for (String s : r.checksSkipped) if (s.contains("Deep check")) mentionsNetwork = true;
        assertTrue(mentionsNetwork);
    }

    @Test
    public void adminListedThreatIsConfirmedWithItsSource() {
        ArrayList<String[]> p = new ArrayList<>();
        p.add(new String[]{"evil-bank.top", "60"});
        RiskEngine.setRemotePatterns(p);
        RiskResult r = RiskEngine.analyzeUrl("https://evil-bank.top/a");
        assertEquals(RiskResult.Verdict.CONFIRMED_THREAT, r.verdict);
        assertTrue(r.hasSource("ADMIN_INTEL"));
    }

    @Test
    public void everyFindingHasEvidenceAndScanMetadata() {
        RiskResult r = RiskEngine.analyzeText("Share OTP immediately or account will be blocked");
        assertEquals(RiskResult.Verdict.SUSPICIOUS, r.verdict);
        assertTrue(r.evidence.size() >= 2);
        assertTrue(r.scanId.length() >= 6);
        assertTrue(r.finishedAt >= r.startedAt);
        assertTrue(r.engine.length() > 5);
    }

    @Test
    public void safetyAdviceIsNotScoredAsScam() {
        assertTrue(RiskEngine.analyzeText("Never share your OTP, PIN or CVV with anyone, including bank staff.").score < 30);
        assertTrue(RiskEngine.analyzeText("123456 is your OTP for a transaction of INR 500. Do not share it with anyone. -HDFC Bank").score < 30);
    }

    @Test
    public void obfuscationIsUndone() {
        assertTrue(RiskEngine.analyzeText("0TP bhejo turant, a/c block hone wala hai").score >= 30);
        assertTrue(RiskEngine.analyzeText("Your k y c is pending, share the o t p now").score >= 30);
    }

    @Test
    public void givingMoneyIsNotADemand() {
        assertTrue(RiskEngine.analyzeText("Hey, I will send you Rs 500 for the movie tickets tonight. I'll pay you back at dinner.").score < 30);
    }

    @Test
    public void lookalikeAndBrandDomainsAreFlagged() {
        assertTrue(RiskEngine.analyzeUrl("https://paytmm.com/login").score >= 30);
        assertTrue(RiskEngine.analyzeUrl("https://sbi.co.in.secure-update-kyc.click/login").score >= 60);
        assertTrue(RiskEngine.analyzeUrl("https://www.sbi.co.in/").score < 30);
    }

    @Test
    public void shortenerIsNeverCalledClean() {
        RiskResult r = RiskEngine.analyzeUrl("https://bit.ly/3abcde");
        assertTrue(r.verdict != RiskResult.Verdict.NO_INDICATORS);
    }

    @Test
    public void networkHelpersAreStrict() {
        assertEquals("sbi-kyc.co.in", LinkIntel.registrableDomain("login.sbi-kyc.co.in"));
        assertEquals("example.com", LinkIntel.registrableDomain("a.b.example.com"));
        assertEquals("1995-08-14T04:00:00Z", LinkIntel.parseRegistrationDate(
                "{\"events\":[{\"eventAction\":\"last changed\",\"eventDate\":\"2024-01-01T00:00:00Z\"},{\"eventAction\":\"registration\",\"eventDate\":\"1995-08-14T04:00:00Z\"}]}"));
        assertTrue(LinkIntel.parseRegistrationDate("{\"events\":[]}") == null);
        assertFalse(LinkIntel.isPublic("127.0.0.1"));
        assertFalse(LinkIntel.isPublic("10.1.2.3"));
        assertFalse(LinkIntel.isPublic("169.254.169.254"));
        assertTrue(LinkIntel.isPublic("8.8.8.8"));
    }

    @Test
    public void externalIntelIsReportedFaithfully() {
        RiskResult r = RiskEngine.analyzeUrl("https://unknown.example/x");
        LinkIntel.applyIntelSource(r, "Google Safe Browsing", "not_configured", "", "");
        assertEquals(RiskResult.Verdict.INCONCLUSIVE, r.verdict);
        LinkIntel.applyIntelSource(r, "URLhaus (abuse.ch)", "error", "timeout", "");
        assertEquals("PARTIAL", r.status);
        LinkIntel.applyIntelSource(r, "VirusTotal", "malicious", "12 malicious of 70 engines", "2026-11-25T10:00:00Z");
        assertEquals(RiskResult.Verdict.CONFIRMED_THREAT, r.verdict);
        assertTrue(r.hasSource("EXTERNAL_INTEL"));
        assertTrue(r.score >= 90);
    }

    @Test
    public void pinLockoutGrowsAndIsCapped() {
        assertEquals(0, AppLock.lockoutMillis(2));
        assertEquals(30000, AppLock.lockoutMillis(3));
        assertEquals(60000, AppLock.lockoutMillis(4));
        assertTrue(AppLock.lockoutMillis(20) <= 15 * 60 * 1000);
    }
}
