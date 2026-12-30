package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.risk.CoachEngine;
import com.safesage.user.risk.RiskEngine;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;
import com.safesage.user.security.SafeWordCrypto;

import org.junit.After;
import org.junit.Test;

import java.util.ArrayList;

public class RiskEngineTest {

    @After
    public void reset() {
        RiskLevel.resetDefaults();
        RiskEngine.setRemotePatterns(new ArrayList<String[]>());
    }

    @Test
    public void kycPhishingMessageIsHighRisk() {
        RiskResult r = RiskEngine.analyzeText("Dear customer your KYC will expire today. Share OTP immediately or "
                + "account will be blocked http://sbi-kyc-update.xyz/login");
        assertTrue(r.score >= 60);
    }

    @Test
    public void harmlessMessageIsLowRisk() {
        RiskResult r = RiskEngine.analyzeText("Hi, are we meeting for lunch tomorrow at 1?");
        assertEquals(RiskLevel.LOW, r.level);
    }

    @Test
    public void digitalArrestIsDetected() {
        RiskResult r = RiskEngine.analyzeText("This is CBI. You are under digital arrest. Do not tell anyone, "
                + "stay on the video call and transfer money to verify.");
        assertTrue(r.score >= 60);
        assertEquals("Authority Impersonator", r.persona);
    }

    @Test
    public void officialUrlIsLowRisk() {
        assertTrue(RiskEngine.analyzeUrl("https://www.google.com/search?q=cats").score < 30);
    }

    @Test
    public void ipApkUrlIsHighRisk() {
        assertTrue(RiskEngine.analyzeUrl("http://192.168.1.5/download/update.apk").score >= 60);
    }

    @Test
    public void invalidUrlDoesNotCrash() {
        assertEquals("Invalid link", RiskEngine.analyzeUrl("http://").category);
    }

    @Test
    public void normalUpiQrIsLowButWarnsAboutPaying() {
        RiskResult r = RiskEngine.analyzeQr("upi://pay?pa=shop@upi&pn=Raj%20Store&am=500");
        assertTrue(r.score < 30);
        assertTrue(r.warnings.get(0).contains("Raj Store"));
    }

    @Test
    public void incompleteUpiQrIsFlagged() {
        assertTrue(RiskEngine.analyzeQr("upi://pay?am=5000").score >= 60);
    }

    @Test
    public void jobOfferScamIsDetected() {
        RiskResult r = RiskEngine.analyzeOffer("Earn 5000 per day from home! No experience needed. Join our "
                + "Telegram group now, limited slots. Pay registration fee Rs 500");
        assertTrue(r.score >= 60);
    }

    @Test
    public void adminPatternsAreApplied() {
        ArrayList<String[]> p = new ArrayList<>();
        p.add(new String[]{"evil-bank.top", "50"});
        RiskEngine.setRemotePatterns(p);
        assertTrue(RiskEngine.analyzeUrl("https://evil-bank.top/a").hasSource("ADMIN_INTEL"));
    }

    @Test
    public void thresholdsCanBeConfigured() {
        RiskLevel.configure(20, 50, 90);
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(25));
        RiskLevel.configure(50, 40, 30);   // invalid -> ignored
        assertEquals(RiskLevel.MEDIUM, RiskLevel.fromScore(25));
    }

    @Test
    public void mergeNeverLowersScore() {
        RiskResult a = RiskEngine.analyzeText("share otp now urgent");
        RiskResult b = RiskEngine.analyzeText("hello");
        assertEquals(a.score, RiskEngine.merge(a, b).score);
    }


    @Test
    public void normalIndianMobileIsLow() {
        assertTrue(RiskEngine.analyzePhone("+91 98251 33427").score < 30);
        assertTrue(RiskEngine.analyzePhone("09876543211").score < 30);
    }

    @Test
    public void telemarketingAndForeignNumbersAreFlagged() {
        assertTrue(RiskEngine.analyzePhone("1409876543").score >= 20);
        RiskResult r = RiskEngine.analyzePhone("+92 300 1234567");
        assertTrue(r.score >= 30);
        assertTrue(r.warnings.toString().contains("International"));
    }

    @Test
    public void shortOrPatternedNumbersAreFlagged() {
        assertEquals("Invalid number", RiskEngine.analyzePhone("12345").category);
        assertTrue(RiskEngine.analyzePhone("9999999999").score >= 20);
    }

    @Test
    public void upiIdChecks() {
        assertTrue(RiskEngine.analyzeUpiId("rahul@oksbi").score < 30);
        assertTrue(RiskEngine.analyzeUpiId("refund.support@xyzpay").score >= 30);
        assertEquals("Invalid UPI ID", RiskEngine.analyzeUpiId("not-an-upi").category);
        assertEquals("UPI ID", RiskEngine.analyzeIdentifier("a.b@ybl").category);
        assertEquals("Phone number", RiskEngine.analyzeIdentifier("9876543210").category);
    }

    @Test
    public void adminPhonePatternMatchesFormattedNumbers() {
        ArrayList<String[]> p = new ArrayList<>();
        p.add(new String[]{"9825133427", "60"});
        RiskEngine.setRemotePatterns(p);
        assertTrue(RiskEngine.analyzePhone("+91 98251 33427").hasSource("ADMIN_INTEL"));
    }

    @Test
    public void coachGivesGuidance() {
        assertTrue(CoachEngine.reply("someone from my bank asks otp").contains("Banks never ask"));
        assertTrue(CoachEngine.reply("video call from CBI officer").contains("digital-arrest"));
    }

    @Test
    public void safeWordHashingWorks() {
        String salt = SafeWordCrypto.newSaltHex();
        String hash = SafeWordCrypto.hash("  Mango Tree ", salt);
        assertTrue(SafeWordCrypto.verify("mango tree", salt, hash));
        assertFalse(SafeWordCrypto.verify("banana", salt, hash));
        assertFalse(SafeWordCrypto.verify("   ", salt, hash));
    }
}
