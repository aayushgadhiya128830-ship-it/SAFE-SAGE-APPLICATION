package com.safesage.user;

import static org.junit.Assert.assertTrue;

import com.safesage.user.risk.RiskEngine;
import com.safesage.user.risk.RiskResult;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

/**
 * Regression guard + honest measurement. The data sets are SYNTHETIC, written by the developers
 * (see the audit report for their limits). The numbers below are the minimums we refuse to fall under.
 *  - dev.tsv          : used while tuning the rules (optimistic)
 *  - holdout.tsv      : written before tuning; after its first run it was used to fix generic gaps (no longer blind)
 *  - adversarial.tsv  : hard phrasing; used for a second tuning round (no longer blind)
 *  - blind2.tsv       : never used for tuning; includes scam types WITHOUT dedicated rules (low recall is expected)
 */
public class DetectionAccuracyTest {

    private static final class M {
        int tp, fp, tn, fn;
        double precision() { return tp + fp == 0 ? 1 : tp / (double) (tp + fp); }
        double recall() { return tp + fn == 0 ? 1 : tp / (double) (tp + fn); }
    }

    private static M run(String file) throws Exception {
        InputStream in = DetectionAccuracyTest.class.getResourceAsStream("/detection/" + file);
        assertTrue("missing " + file, in != null);
        M m = new M();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("#") || line.trim().isEmpty()) continue;
                String[] p = line.split("\t", 3);
                boolean mal = p[1].equals("MAL");
                RiskResult r;
                switch (p[0]) {
                    case "url": r = RiskEngine.analyzeUrl(p[2]); break;
                    case "upi": case "phone": r = RiskEngine.analyzeIdentifier(p[2]); break;
                    default: r = RiskEngine.analyzeText(p[2]);
                }
                boolean pos = r.score >= 30;
                if (mal && pos) m.tp++; else if (!mal && pos) m.fp++; else if (!mal) m.tn++; else m.fn++;
            }
        }
        return m;
    }

    @Test
    public void devSet() throws Exception {
        M m = run("dev.tsv");
        assertTrue("precision " + m.precision(), m.precision() >= 0.95);
        assertTrue("recall " + m.recall(), m.recall() >= 0.95);
    }

    @Test
    public void holdoutSet() throws Exception {
        M m = run("holdout.tsv");
        assertTrue("precision " + m.precision(), m.precision() >= 0.95);
        assertTrue("recall " + m.recall(), m.recall() >= 0.90);
    }

    @Test
    public void adversarialSet() throws Exception {
        M m = run("adversarial.tsv");
        assertTrue("precision " + m.precision(), m.precision() >= 0.90);
        assertTrue("recall " + m.recall(), m.recall() >= 0.85);
    }

    @Test
    public void blindSetKeepsNoFalseAlarmsAndItsMeasuredRecall() throws Exception {
        M m = run("blind2.tsv");
        assertTrue("precision " + m.precision(), m.precision() >= 0.95);   // measured 1.00
        assertTrue("recall " + m.recall(), m.recall() >= 0.50);            // measured 0.55 overall (0.44 on messages alone)
    }
}
