package com.safesage.user.network.resilience;

/**
 * Stops hammering a dependency that is failing. CLOSED -> (threshold failures, or one "fatal" failure) -> OPEN
 * -> (cooldown elapsed) -> HALF_OPEN (exactly one probe request) -> CLOSED on success / OPEN again on failure.
 * Pure Java with an injectable clock so every transition is unit-tested.
 */
public final class CircuitBreaker {
    public enum State { CLOSED, OPEN, HALF_OPEN }

    public interface Clock { long now(); }

    public static final Clock SYSTEM = new Clock() {
        @Override public long now() { return System.currentTimeMillis(); }
    };

    private final int threshold;
    private final long cooldownMs;
    private final Clock clock;
    private int consecutiveFailures;
    private long openUntil;          // 0 = closed
    private boolean probeInFlight;

    public CircuitBreaker(int threshold, long cooldownMs, Clock clock) {
        this.threshold = Math.max(1, threshold);
        this.cooldownMs = Math.max(1, cooldownMs);
        this.clock = clock;
    }

    /** True when a request may be sent now. In HALF_OPEN only one caller at a time gets true. */
    public synchronized boolean allowRequest() {
        if (openUntil == 0) return true;
        if (clock.now() < openUntil) return false;
        if (probeInFlight) return false;
        probeInFlight = true;
        return true;
    }

    public synchronized void recordSuccess() {
        consecutiveFailures = 0;
        openUntil = 0;
        probeInFlight = false;
    }

    /**
     * @param tripNow     open immediately (use when waiting is the only cure: empty credit, revoked key, rate limit)
     * @param cooldownMsOverride cooldown for this trip, or 0 for the default
     */
    public synchronized void recordFailure(boolean tripNow, long cooldownMsOverride) {
        probeInFlight = false;
        consecutiveFailures++;
        boolean failedProbe = openUntil != 0;
        if (tripNow || failedProbe || consecutiveFailures >= threshold) {
            openUntil = clock.now() + (cooldownMsOverride > 0 ? cooldownMsOverride : cooldownMs);
        }
    }

    public synchronized State state() {
        if (openUntil == 0) return State.CLOSED;
        return clock.now() < openUntil ? State.OPEN : State.HALF_OPEN;
    }

    /** Milliseconds until the next probe is allowed (0 when closed or already half-open). */
    public synchronized long msUntilRetry() {
        return openUntil == 0 ? 0 : Math.max(0, openUntil - clock.now());
    }
}
