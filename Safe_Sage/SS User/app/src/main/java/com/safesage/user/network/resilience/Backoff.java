package com.safesage.user.network.resilience;

/** Exponential back-off with jitter, so many phones retrying at once do not hit a recovering server together. */
public final class Backoff {
    private Backoff() {}

    /**
     * @param attempt zero-based retry number
     * @param random  a value in [0,1) (inject for tests; use Math.random() in production)
     * @return delay between half and the full exponential step, never above capMs
     */
    public static long delayMs(int attempt, long baseMs, long capMs, double random) {
        long exp = baseMs;
        for (int i = 0; i < attempt && exp < capMs; i++) exp = exp * 2;
        exp = Math.min(exp, capMs);
        double r = Math.max(0, Math.min(0.999999, random));
        return exp / 2 + (long) (r * (exp / 2.0));
    }
}
