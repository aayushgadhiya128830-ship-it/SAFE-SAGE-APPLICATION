package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.network.resilience.Backoff;
import com.safesage.user.network.resilience.CircuitBreaker;

import org.junit.Test;

public class CircuitBreakerTest {

    private static final class FakeClock implements CircuitBreaker.Clock {
        long t = 1000;
        @Override public long now() { return t; }
    }

    @Test
    public void staysClosedBelowThresholdAndOpensAtThreshold() {
        FakeClock c = new FakeClock();
        CircuitBreaker b = new CircuitBreaker(3, 30000, c);
        b.recordFailure(false, 0);
        b.recordFailure(false, 0);
        assertEquals(CircuitBreaker.State.CLOSED, b.state());
        assertTrue(b.allowRequest());
        b.recordFailure(false, 0);
        assertEquals(CircuitBreaker.State.OPEN, b.state());
        assertFalse(b.allowRequest());
        assertEquals(30000, b.msUntilRetry());
    }

    @Test
    public void successResetsTheFailureCount() {
        CircuitBreaker b = new CircuitBreaker(3, 30000, new FakeClock());
        b.recordFailure(false, 0);
        b.recordFailure(false, 0);
        b.recordSuccess();
        b.recordFailure(false, 0);
        b.recordFailure(false, 0);
        assertEquals(CircuitBreaker.State.CLOSED, b.state());
    }

    @Test
    public void fatalFailureOpensImmediatelyWithItsOwnCooldown() {
        FakeClock c = new FakeClock();
        CircuitBreaker b = new CircuitBreaker(3, 30000, c);
        b.recordFailure(true, 600000);
        assertEquals(CircuitBreaker.State.OPEN, b.state());
        assertEquals(600000, b.msUntilRetry());
    }

    @Test
    public void halfOpenAllowsExactlyOneProbeAndClosesOnSuccess() {
        FakeClock c = new FakeClock();
        CircuitBreaker b = new CircuitBreaker(1, 1000, c);
        b.recordFailure(false, 0);
        assertFalse(b.allowRequest());
        c.t += 1000;
        assertEquals(CircuitBreaker.State.HALF_OPEN, b.state());
        assertTrue(b.allowRequest());          // the probe
        assertFalse(b.allowRequest());         // nobody else while the probe is in flight
        b.recordSuccess();
        assertEquals(CircuitBreaker.State.CLOSED, b.state());
        assertTrue(b.allowRequest());
    }

    @Test
    public void failedProbeReopensTheCircuit() {
        FakeClock c = new FakeClock();
        CircuitBreaker b = new CircuitBreaker(5, 1000, c);   // threshold is irrelevant for a failed probe
        b.recordFailure(true, 0);
        c.t += 1000;
        assertTrue(b.allowRequest());
        b.recordFailure(false, 0);
        assertEquals(CircuitBreaker.State.OPEN, b.state());
        assertFalse(b.allowRequest());
    }

    @Test
    public void backoffGrowsIsCappedAndJittered() {
        assertEquals(150, Backoff.delayMs(0, 300, 2000, 0.0));
        assertTrue(Backoff.delayMs(0, 300, 2000, 0.999) <= 300);
        assertTrue(Backoff.delayMs(1, 300, 2000, 0.0) == 300);
        assertTrue(Backoff.delayMs(10, 300, 2000, 0.999) <= 2000);
        assertTrue(Backoff.delayMs(10, 300, 2000, 0.0) >= 1000);
        assertTrue(Backoff.delayMs(3, 300, 2000, 5.0) <= 2000);      // out-of-range random is clamped
    }
}
