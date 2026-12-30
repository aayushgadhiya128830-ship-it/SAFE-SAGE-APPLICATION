package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.risk.RiskEngine;
import com.safesage.user.risk.RiskResult;

import org.junit.Test;

import java.util.Random;

/** The engine must stay fast and never crash, whatever another app shares with us (the share-in is exported). */
public class EngineRobustnessTest {
    private static String rep(String unit, int n) {
        StringBuilder b = new StringBuilder(n + unit.length());
        while (b.length() < n) b.append(unit);
        return b.toString();
    }

    @Test
    public void megabyteInputsOfEveryHostileShapeFinishQuicklyWithoutCrashing() {
        String[] units = {"a", "otp ", "share your otp now. ", ". ", "http://a.b-c.xyz/", "0", "k y c ", "(((", "a/c ", "Rs ", "pay ", "a-", "a.", "1 ", "x@",
                "\u0000", "\uD83D\uDE00", "\n", " ", "%", "99% daily ", "make 5-9k "};
        for (String u : units) {
            String s = rep(u, 1_000_000);
            long t0 = System.nanoTime();
            RiskResult[] rs = {RiskEngine.analyzeText(s), RiskEngine.analyzeOffer(s), RiskEngine.analyzeUrl(s), RiskEngine.analyzeQr(s), RiskEngine.analyzeIdentifier(s)};
            long ms = (System.nanoTime() - t0) / 1_000_000;
            assertTrue("unit [" + u + "] took " + ms + " ms", ms < 4000);
            for (RiskResult r : rs) assertFalse("unit [" + u + "] failed", r.verdict == RiskResult.Verdict.SCAN_FAILED);
        }
    }

    @Test
    public void truncationIsDeclaredNotHidden() {
        RiskResult r = RiskEngine.analyzeText(rep("hello there ", 20000));
        boolean declared = false;
        for (String s : r.checksSkipped) if (s.contains("not analysed")) declared = true;
        assertTrue(declared);
        assertEquals(RiskResult.Verdict.NO_INDICATORS, r.verdict);
    }

    @Test
    public void scamWordsBeyondTheCapAreNotSilentlyTreatedAsClean() {
        // the cap applies to the TAIL: a scam in the first 5,000 characters is still found
        String s = "Share your OTP immediately or your account will be blocked. " + rep("filler words here ", 30000);
        RiskResult r = RiskEngine.analyzeText(s);
        assertTrue(r.score >= 30);
    }

    @Test
    public void nullEmptyAndOddInputsAreSafe() {
        assertTrue(RiskEngine.analyzeText(null).verdict != RiskResult.Verdict.SCAN_FAILED);
        assertTrue(RiskEngine.analyzeText("").verdict != RiskResult.Verdict.SCAN_FAILED);
        assertTrue(RiskEngine.analyzeUrl(null).score >= 30);
        assertTrue(RiskEngine.analyzeIdentifier(null).score >= 0);
        assertTrue(RiskEngine.analyzeQr(null).score >= 0);
        RiskEngine.analyzeText("\uFFFF\uD800 broken surrogate \u0000\u0001");
    }

    @Test
    public void seededFuzzNeverThrowsOrStalls() {
        Random rnd = new Random(42);
        String alphabet = "ab0 .:/@-_()\n%$\u20b9 otp kyc rs pay http www .com .xyz";
        long t0 = System.nanoTime();
        for (int i = 0; i < 400; i++) {
            StringBuilder sb = new StringBuilder();
            int len = rnd.nextInt(12000);
            for (int k = 0; k < len; k++) sb.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
            String s = sb.toString();
            RiskEngine.analyzeText(s);
            RiskEngine.analyzeUrl(s);
            RiskEngine.analyzeIdentifier(s.substring(0, Math.min(40, s.length())));
        }
        assertTrue("fuzz took " + (System.nanoTime() - t0) / 1_000_000 + " ms", (System.nanoTime() - t0) / 1_000_000 < 30000);
    }

    @Test
    public void aFailedScanIsNeverReportedAsClean() {
        RiskResult r = RiskEngine.scanFailed("text", "StackOverflowError");
        assertEquals(RiskResult.Verdict.SCAN_FAILED, r.verdict);
        assertEquals("FAILED", r.status);
        assertFalse(r.explanation.toLowerCase().contains("safe"));
    }
}
