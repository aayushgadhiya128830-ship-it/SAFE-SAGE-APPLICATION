package com.safesage.user.network.resilience;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tries a list of equivalent endpoints in order with retry, back-off, per-endpoint circuit breakers and failover.
 * Which failures fail over, which do not, and which open a breaker is decided here once, in one tested place:
 *  - request / user problems (bad_request, limit, unauthorized): another endpoint will not help -> stop, breaker untouched
 *  - the endpoint answered but the model output was unusable (invalid_output): try the next endpoint, breaker untouched
 *  - transient (network, timeout, unavailable): retry the same endpoint with back-off, then fail over, breaker after N failures
 *  - billing / auth_failed / rate_limited / ai_disabled: waiting is the only cure -> open the breaker at once, fail over
 */
public final class ChainRunner {
    public static final String NETWORK = "network", TIMEOUT = "timeout", UNAVAILABLE = "unavailable",
            BILLING = "billing", AUTH_FAILED = "auth_failed", RATE_LIMITED = "rate_limited", LIMIT = "limit",
            BAD_REQUEST = "bad_request", INVALID_OUTPUT = "invalid_output", UNAUTHORIZED = "unauthorized",
            AI_DISABLED = "ai_disabled", ALL_DOWN = "all_providers_unavailable", CIRCUIT_OPEN = "circuit_open",
            NOT_CONFIGURED = "not_configured";

    private static final Set<String> NO_FAILOVER = new HashSet<>(Arrays.asList(BAD_REQUEST, LIMIT, UNAUTHORIZED));
    private static final Set<String> TRANSIENT = new HashSet<>(Arrays.asList(NETWORK, TIMEOUT, UNAVAILABLE));
    private static final Set<String> TRIP_NOW = new HashSet<>(Arrays.asList(BILLING, AUTH_FAILED, RATE_LIMITED, AI_DISABLED));
    /** Most informative first: this is the error reported when every endpoint failed. */
    private static final List<String> RANK = Arrays.asList(BILLING, AUTH_FAILED, RATE_LIMITED, AI_DISABLED, ALL_DOWN,
            TIMEOUT, NETWORK, UNAVAILABLE, INVALID_OUTPUT);

    public interface Sleeper { void sleep(long ms) throws InterruptedException; }

    public static final Sleeper THREAD_SLEEPER = new Sleeper() {
        @Override public void sleep(long ms) throws InterruptedException { Thread.sleep(ms); }
    };

    public interface Attempt<T> { Outcome<T> call(String endpoint) throws Exception; }

    public static final class Outcome<T> {
        public final T value;
        public final String code;
        public final long retryAfterMs;

        private Outcome(T value, String code, long retryAfterMs) {
            this.value = value; this.code = code; this.retryAfterMs = retryAfterMs;
        }
        public static <T> Outcome<T> ok(T value) { return new Outcome<>(value, null, 0); }
        public static <T> Outcome<T> fail(String code) { return new Outcome<>(null, code, 0); }
        public static <T> Outcome<T> fail(String code, long retryAfterMs) { return new Outcome<>(null, code, retryAfterMs); }
    }

    public static final class Result<T> {
        public final T value;
        public final String code;          // null on success
        public final String endpoint;      // the endpoint that answered (success) or answered last (failure)
        public final int attempts, skipped;
        public final long retryInMs;       // when every endpoint is paused: shortest wait

        Result(T value, String code, String endpoint, int attempts, int skipped, long retryInMs) {
            this.value = value; this.code = code; this.endpoint = endpoint;
            this.attempts = attempts; this.skipped = skipped; this.retryInMs = retryInMs;
        }
        public boolean ok() { return value != null; }
    }

    private final ConcurrentHashMap<String, CircuitBreaker> breakers = new ConcurrentHashMap<>();
    private final int threshold, perEndpointAttempts;
    private final long cooldownMs;
    private final CircuitBreaker.Clock clock;
    private final Sleeper sleeper;
    private final Random rng;

    public ChainRunner(int threshold, long cooldownMs, int perEndpointAttempts,
                       CircuitBreaker.Clock clock, Sleeper sleeper, Random rng) {
        this.threshold = threshold; this.cooldownMs = cooldownMs;
        this.perEndpointAttempts = Math.max(1, perEndpointAttempts);
        this.clock = clock; this.sleeper = sleeper; this.rng = rng;
    }

    private CircuitBreaker breaker(String endpoint) {
        CircuitBreaker b = breakers.get(endpoint);
        if (b == null) {
            b = new CircuitBreaker(threshold, cooldownMs, clock);
            CircuitBreaker prev = breakers.putIfAbsent(endpoint, b);
            if (prev != null) b = prev;
        }
        return b;
    }

    public CircuitBreaker.State stateOf(String endpoint) { return breaker(endpoint).state(); }

    private static String moreInformative(String best, String code) {
        if (best == null) return code;
        int a = RANK.indexOf(best), b = RANK.indexOf(code);
        if (a < 0) a = RANK.size();
        if (b < 0) b = RANK.size();
        return b < a ? code : best;
    }

    public <T> Result<T> run(List<String> endpoints, Attempt<T> attempt) {
        String best = null, lastEp = null;
        long minRetry = Long.MAX_VALUE;
        int attempts = 0, skipped = 0;
        for (String ep : endpoints) {
            CircuitBreaker br = breaker(ep);
            if (!br.allowRequest()) { skipped++; minRetry = Math.min(minRetry, br.msUntilRetry()); continue; }
            lastEp = ep;
            Outcome<T> out = null;
            for (int i = 0; i < perEndpointAttempts; i++) {
                attempts++;
                try { out = attempt.call(ep); } catch (Exception e) { out = Outcome.fail(NETWORK); }
                if (out == null) out = Outcome.fail(UNAVAILABLE);
                if (out.value != null) break;
                if (!TRANSIENT.contains(out.code) || i == perEndpointAttempts - 1) break;
                try { sleeper.sleep(Backoff.delayMs(i, 300, 2000, rng.nextDouble())); }
                catch (InterruptedException ie) { Thread.currentThread().interrupt(); break; }
            }
            if (out.value != null) {
                br.recordSuccess();
                return new Result<>(out.value, null, ep, attempts, skipped, 0);
            }
            String code = out.code == null ? UNAVAILABLE : out.code;
            if (NO_FAILOVER.contains(code)) {
                br.recordSuccess();                         // the endpoint is healthy; the request is the problem
                return new Result<T>(null, code, ep, attempts, skipped, 0);
            }
            if (INVALID_OUTPUT.equals(code)) {
                br.recordSuccess();
            } else if (TRIP_NOW.contains(code)) {
                long cd = RATE_LIMITED.equals(code)
                        ? (out.retryAfterMs > 0 ? Math.max(5000, Math.min(out.retryAfterMs, 600000)) : 60000)
                        : AI_DISABLED.equals(code) ? 300000 : 600000;
                br.recordFailure(true, cd);
            } else {
                br.recordFailure(false, 0);
            }
            best = moreInformative(best, code);
        }
        long retry = minRetry == Long.MAX_VALUE ? 0 : minRetry;
        if (best == null) return new Result<T>(null, skipped > 0 ? CIRCUIT_OPEN : NOT_CONFIGURED, lastEp, attempts, skipped, retry);
        return new Result<T>(null, best, lastEp, attempts, skipped, retry);
    }
}
