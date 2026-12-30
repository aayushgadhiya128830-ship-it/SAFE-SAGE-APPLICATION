package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.network.resilience.ChainRunner;
import com.safesage.user.network.resilience.ChainRunner.Outcome;
import com.safesage.user.network.resilience.CircuitBreaker;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

public class ChainRunnerTest {

    private static final class FakeClock implements CircuitBreaker.Clock {
        long t = 1000;
        @Override public long now() { return t; }
    }

    /** Scripted endpoints: each call to an endpoint pops its next outcome (the last one repeats). */
    private static final class Script implements ChainRunner.Attempt<String> {
        final Map<String, List<Outcome<String>>> plan = new HashMap<>();
        final List<String> calls = new ArrayList<>();
        Script on(String ep, Outcome<String> first) { return on(ep, first, null); }
        Script on(String ep, Outcome<String> first, Outcome<String> then) {
            List<Outcome<String>> l = new ArrayList<>();
            l.add(first);
            if (then != null) l.add(then);
            plan.put(ep, l);
            return this;
        }
        @Override public Outcome<String> call(String ep) {
            calls.add(ep);
            List<Outcome<String>> l = plan.get(ep);
            return l.size() > 1 ? l.remove(0) : l.get(0);
        }
    }

    private final List<Long> slept = new ArrayList<>();
    private final FakeClock clock = new FakeClock();

    private ChainRunner runner(int attemptsPerEndpoint) {
        return new ChainRunner(3, 30000, attemptsPerEndpoint, clock, new ChainRunner.Sleeper() {
            @Override public void sleep(long ms) { slept.add(ms); }
        }, new Random(1));
    }

    private static Outcome<String> ok(String v) { return Outcome.ok(v); }
    private static Outcome<String> fail(String code) { return Outcome.fail(code); }

    @Test
    public void firstHealthyEndpointWins() {
        Script s = new Script().on("A", ok("a")).on("B", ok("b"));
        ChainRunner.Result<String> r = runner(2).run(Arrays.asList("A", "B"), s);
        assertTrue(r.ok());
        assertEquals("a", r.value);
        assertEquals(Arrays.asList("A"), s.calls);
    }

    @Test
    public void transientErrorRetriesWithBackoffThenSucceeds() {
        Script s = new Script().on("A", fail(ChainRunner.NETWORK), ok("a"));
        ChainRunner.Result<String> r = runner(2).run(Arrays.asList("A"), s);
        assertTrue(r.ok());
        assertEquals(2, r.attempts);
        assertEquals(1, slept.size());
        assertTrue(slept.get(0) >= 150 && slept.get(0) <= 300);
    }

    @Test
    public void persistentTransientErrorFailsOverToTheNextEndpoint() {
        Script s = new Script().on("A", fail(ChainRunner.TIMEOUT)).on("B", ok("b"));
        ChainRunner.Result<String> r = runner(2).run(Arrays.asList("A", "B"), s);
        assertTrue(r.ok());
        assertEquals("b", r.value);
        assertEquals(Arrays.asList("A", "A", "B"), s.calls);
    }

    @Test
    public void badRequestAndUserLimitNeverFailOver() {
        for (String code : new String[]{ChainRunner.BAD_REQUEST, ChainRunner.LIMIT, ChainRunner.UNAUTHORIZED}) {
            Script s = new Script().on("A", fail(code)).on("B", ok("b"));
            ChainRunner.Result<String> r = runner(2).run(Arrays.asList("A", "B"), s);
            assertFalse(r.ok());
            assertEquals(code, r.code);
            assertEquals(Arrays.asList("A"), s.calls);        // no retry, no failover
        }
    }

    @Test
    public void billingFailsOverAndOpensThatEndpointsBreakerImmediately() {
        ChainRunner rn = runner(2);
        Script s = new Script().on("A", fail(ChainRunner.BILLING)).on("B", ok("b"));
        ChainRunner.Result<String> r1 = rn.run(Arrays.asList("A", "B"), s);
        assertEquals("b", r1.value);
        assertEquals(CircuitBreaker.State.OPEN, rn.stateOf("A"));
        s.calls.clear();
        ChainRunner.Result<String> r2 = rn.run(Arrays.asList("A", "B"), s);
        assertEquals("b", r2.value);
        assertEquals(Arrays.asList("B"), s.calls);             // A is skipped without a network call
        assertEquals(1, r2.skipped);
    }

    @Test
    public void everyEndpointDownReportsTheMostInformativeCode() {
        Script s = new Script().on("A", fail(ChainRunner.UNAVAILABLE)).on("B", fail(ChainRunner.BILLING));
        ChainRunner.Result<String> r = runner(1).run(Arrays.asList("A", "B"), s);
        assertFalse(r.ok());
        assertEquals(ChainRunner.BILLING, r.code);
    }

    @Test
    public void whenAllBreakersAreOpenTheAnswerIsImmediateWithRetryTime() {
        ChainRunner rn = runner(1);
        Script s = new Script().on("A", fail(ChainRunner.BILLING));
        rn.run(Arrays.asList("A"), s);
        s.calls.clear();
        ChainRunner.Result<String> r = rn.run(Arrays.asList("A"), s);
        assertEquals(ChainRunner.CIRCUIT_OPEN, r.code);
        assertTrue(s.calls.isEmpty());
        assertEquals(600000, r.retryInMs);
    }

    @Test
    public void circuitRecoversAfterTheCooldownWithOneProbe() {
        ChainRunner rn = runner(1);
        Script s = new Script().on("A", fail(ChainRunner.BILLING), ok("a"));
        rn.run(Arrays.asList("A"), s);
        clock.t += 600000;
        ChainRunner.Result<String> r = rn.run(Arrays.asList("A"), s);
        assertEquals("a", r.value);
        assertEquals(CircuitBreaker.State.CLOSED, rn.stateOf("A"));
    }

    @Test
    public void rateLimitHonoursRetryAfter() {
        ChainRunner rn = runner(1);
        Script s = new Script().on("A", Outcome.<String>fail(ChainRunner.RATE_LIMITED, 120000));
        rn.run(Arrays.asList("A"), s);
        ChainRunner.Result<String> r = rn.run(Arrays.asList("A"), s);
        assertEquals(ChainRunner.CIRCUIT_OPEN, r.code);
        assertEquals(120000, r.retryInMs);
    }

    @Test
    public void badModelOutputFailsOverButDoesNotPenaliseTheEndpoint() {
        ChainRunner rn = runner(1);
        Script s = new Script().on("A", fail(ChainRunner.INVALID_OUTPUT)).on("B", ok("b"));
        ChainRunner.Result<String> r = rn.run(Arrays.asList("A", "B"), s);
        assertEquals("b", r.value);
        assertEquals(CircuitBreaker.State.CLOSED, rn.stateOf("A"));
    }

    @Test
    public void repeatedTransientFailuresOpenTheBreakerAfterTheThreshold() {
        ChainRunner rn = runner(1);                           // threshold is 3
        Script s = new Script().on("A", fail(ChainRunner.NETWORK));
        for (int i = 0; i < 3; i++) rn.run(Arrays.asList("A"), s);
        assertEquals(CircuitBreaker.State.OPEN, rn.stateOf("A"));
        s.calls.clear();
        assertEquals(ChainRunner.CIRCUIT_OPEN, rn.run(Arrays.asList("A"), s).code);
        assertTrue(s.calls.isEmpty());
    }

    @Test
    public void exceptionsFromTheAttemptAreMappedNotPropagated() {
        ChainRunner.Result<String> r = runner(1).run(Arrays.asList("A"), new ChainRunner.Attempt<String>() {
            @Override public Outcome<String> call(String ep) throws Exception { throw new IllegalStateException("boom"); }
        });
        assertFalse(r.ok());
        assertEquals(ChainRunner.NETWORK, r.code);
    }

    @Test
    public void noEndpointsMeansNotConfigured() {
        assertEquals(ChainRunner.NOT_CONFIGURED, runner(1).run(new ArrayList<String>(), new Script()).code);
    }
}
