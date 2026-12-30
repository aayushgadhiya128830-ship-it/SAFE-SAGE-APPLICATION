package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.network.resilience.ChainRunner;
import com.safesage.user.network.resilience.FailureCodes;

import org.junit.Test;

public class FailureCodesTest {
    @Test
    public void proxyCodesPassThroughAndStatusIsTheFallback() {
        assertEquals("billing", FailureCodes.codeFor(503, "billing"));
        assertEquals("app_check", FailureCodes.codeFor(401, "app_check"));
        assertEquals("app_check_unavailable", FailureCodes.codeFor(503, "app_check_unavailable"));
        assertEquals("limit", FailureCodes.codeFor(429, "limit"));
        assertEquals("all_providers_unavailable", FailureCodes.codeFor(503, "all_providers_unavailable"));
        assertEquals(ChainRunner.UNAUTHORIZED, FailureCodes.codeFor(401, ""));
        assertEquals(ChainRunner.RATE_LIMITED, FailureCodes.codeFor(429, ""));
        assertEquals(ChainRunner.BAD_REQUEST, FailureCodes.codeFor(400, ""));
        assertEquals(ChainRunner.UNAVAILABLE, FailureCodes.codeFor(500, ""));
        assertEquals(ChainRunner.UNAVAILABLE, FailureCodes.codeFor(502, "something_new"));   // unknown codes never crash or leak
        assertEquals(ChainRunner.UNAVAILABLE, FailureCodes.codeFor(500, null));
    }

    @Test
    public void everyCodeHasADistinctHonestMessage() {
        String[] codes = {"billing", "auth_failed", "rate_limited", "limit", "timeout", "invalid_output", "bad_request",
                "unauthorized", "ai_disabled", "all_providers_unavailable", "network", "not_configured", "circuit_open", "app_check", "app_check_unavailable"};
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (String c : codes) {
            String m = FailureCodes.friendly(c, 0);
            assertTrue(c, m.length() > 10);
            assertTrue(c + " duplicated", seen.add(m));
            assertFalse(m.toLowerCase().contains("api key"));       // never reveals credentials or vendors' internals
        }
        assertTrue(FailureCodes.friendly("circuit_open", 45000).contains("45"));
        assertEquals("AI service unavailable", FailureCodes.friendly("whatever", 0));
        assertEquals("AI service unavailable", FailureCodes.friendly(null, 0));
    }
}
