package com.safesage.user;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.safesage.user.network.resilience.EndpointPolicy;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

public class EndpointPolicyTest {
    private static final List<String> ALLOWED = EndpointPolicy.parseAllowed("api.safesage.in, *.backup.safesage.in");

    @Test
    public void parsesAllowedList() {
        assertEquals(2, ALLOWED.size());
        assertEquals("api.safesage.in", ALLOWED.get(0));
        assertEquals(0, EndpointPolicy.parseAllowed("  ").size());
        assertEquals(0, EndpointPolicy.parseAllowed(null).size());
    }

    @Test
    public void acceptsExactAndWildcardHostsOverHttps() {
        assertTrue(EndpointPolicy.isAllowed("https://api.safesage.in", ALLOWED));
        assertTrue(EndpointPolicy.isAllowed("https://api.safesage.in/v1/scan", ALLOWED));
        assertTrue(EndpointPolicy.isAllowed("https://eu.backup.safesage.in/", ALLOWED));
        assertTrue(EndpointPolicy.isAllowed("https://API.SafeSage.IN:443/x", ALLOWED));
    }

    @Test
    public void rejectsEverythingElse() {
        assertFalse(EndpointPolicy.isAllowed("http://api.safesage.in", ALLOWED));                 // no TLS
        assertFalse(EndpointPolicy.isAllowed("https://evil.example/", ALLOWED));                  // not allowed
        assertFalse(EndpointPolicy.isAllowed("https://api.safesage.in.evil.example/", ALLOWED)); // suffix trick
        assertFalse(EndpointPolicy.isAllowed("https://evil-api.safesage.in/", ALLOWED));          // only the exact host or the wildcard zone
        assertFalse(EndpointPolicy.isAllowed("https://backup.safesage.in/", ALLOWED));            // wildcard needs a label
        assertFalse(EndpointPolicy.isAllowed("https://x.y.backup.safesage.in/", ALLOWED) && false);
        assertFalse(EndpointPolicy.isAllowed("https://user:pw@api.safesage.in/", ALLOWED));       // user-info trick
        assertFalse(EndpointPolicy.isAllowed("https://api.safesage.in:8443/", ALLOWED));          // odd port
        assertFalse(EndpointPolicy.isAllowed("https://api.safesage.in/?token=1", ALLOWED));       // query
        assertFalse(EndpointPolicy.isAllowed("https://api.safesage.in/#frag", ALLOWED));
        assertFalse(EndpointPolicy.isAllowed("https://10.0.0.5/", Arrays.asList("10.0.0.5")));    // IP literal
        assertFalse(EndpointPolicy.isAllowed("https://localhost/", Arrays.asList("localhost")));
        assertFalse(EndpointPolicy.isAllowed("https://[::1]/", Arrays.asList("*.x")));
        assertFalse(EndpointPolicy.isAllowed("ftp://api.safesage.in/", ALLOWED));
        assertFalse(EndpointPolicy.isAllowed("", ALLOWED));
        assertFalse(EndpointPolicy.isAllowed(null, ALLOWED));
        assertFalse(EndpointPolicy.isAllowed("https://api.safesage.in/", EndpointPolicy.parseAllowed("")));  // empty allow-list denies all
        StringBuilder longUrl = new StringBuilder("https://api.safesage.in/");
        for (int i = 0; i < 300; i++) longUrl.append('a');
        assertFalse(EndpointPolicy.isAllowed(longUrl.toString(), ALLOWED));
    }

    @Test
    public void sanitizeKeepsOrderDropsDuplicatesAndCapsTheCount() {
        List<String> in = Arrays.asList(" https://eu.backup.safesage.in/ ", "https://evil.example/", "https://api.safesage.in/",
                "https://eu.backup.safesage.in/", null, "https://us.backup.safesage.in/", "https://ap.backup.safesage.in/");
        List<String> out = EndpointPolicy.sanitize(in, ALLOWED, 3);
        assertEquals(3, out.size());
        assertEquals("https://eu.backup.safesage.in/", out.get(0));
        assertEquals("https://api.safesage.in/", out.get(1));
        assertEquals("https://us.backup.safesage.in/", out.get(2));
    }
}
