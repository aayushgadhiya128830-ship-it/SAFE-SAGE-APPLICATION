package com.safesage.user.risk;

/** Risk bands. Thresholds can be tuned by admins via appConfiguration/config. */
public enum RiskLevel {
    LOW, MEDIUM, HIGH, CRITICAL;

    public static final int MEDIUM_AT_DEFAULT = 30;
    private static volatile int medium = 30, high = 60, critical = 80;

    public static void configure(int m, int h, int c) {
        if (m > 0 && m < h && h < c && c <= 100) { medium = m; high = h; critical = c; }
    }

    public static void resetDefaults() { medium = 30; high = 60; critical = 80; }

    public static RiskLevel fromScore(int s) {
        if (s < medium) return LOW;
        if (s < high) return MEDIUM;
        if (s < critical) return HIGH;
        return CRITICAL;
    }

    public static RiskLevel parse(String s) {
        try { return valueOf(s == null ? "LOW" : s.toUpperCase()); } catch (Exception e) { return LOW; }
    }

    public String label() {
        switch (this) {
            case LOW: return "NO INDICATORS";
            case MEDIUM: return "MEDIUM RISK";
            case HIGH: return "HIGH RISK";
            default: return "CRITICAL";
        }
    }
}
