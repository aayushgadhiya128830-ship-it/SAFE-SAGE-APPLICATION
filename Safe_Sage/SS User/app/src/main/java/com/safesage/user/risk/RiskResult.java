package com.safesage.user.risk;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Result of one scan: score, verdict, evidence and which checks ran / did not run. */
public class RiskResult {

    public enum Verdict {
        CONFIRMED_THREAT("CONFIRMED THREAT"),
        SUSPICIOUS("SUSPICIOUS"),
        NO_INDICATORS("NO INDICATORS FOUND"),
        INCONCLUSIVE("INCONCLUSIVE"),
        SCAN_FAILED("SCAN FAILED");

        public final String label;
        Verdict(String l) { label = l; }
    }

    public static final class Evidence {
        public final String source;    // RULE | ADMIN_INTEL | NETWORK | EXTERNAL_INTEL | AI
        public final String severity;  // INFO | LOW | MEDIUM | HIGH
        public final String text;
        public Evidence(String source, String severity, String text) {
            this.source = source; this.severity = severity; this.text = text;
        }
    }

    public int score;
    public RiskLevel level = RiskLevel.LOW;
    public String category = "General";
    public String persona = "";
    public final List<String> tactics = new ArrayList<>();
    public final List<String> warnings = new ArrayList<>();
    public final List<String> actions = new ArrayList<>();
    public String explanation = "";
    public String source = "rules";

    public Verdict verdict = Verdict.INCONCLUSIVE;
    public String confidence = "LOW";       // LOW | MEDIUM | HIGH
    public String status = "COMPLETE";      // COMPLETE | PARTIAL | FAILED
    public String scanId = UUID.randomUUID().toString().substring(0, 8);
    public String kind = "text";
    public String engine = "SafeSage rules engine 2.0";
    public long startedAt = System.currentTimeMillis();
    public long finishedAt = startedAt;
    public final List<Evidence> evidence = new ArrayList<>();
    public final List<String> checksRun = new ArrayList<>();
    public final List<String> checksSkipped = new ArrayList<>();

    public void addEvidence(String source, String severity, String text) {
        evidence.add(new Evidence(source, severity, text));
        warnings.add(text);
    }

    public boolean hasSource(String src) {
        for (Evidence e : evidence) if (e.source.equals(src)) return true;
        return false;
    }
}
