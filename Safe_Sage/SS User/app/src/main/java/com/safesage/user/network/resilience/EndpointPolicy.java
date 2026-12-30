package com.safesage.user.network.resilience;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Decides which backend URLs the app may talk to. The app sends the user's Firebase ID token and the scanned
 * content to these endpoints, so an administrator-editable list must never be able to point it at an arbitrary host.
 * Allowed entries are compiled into the app: an exact host ("api.example.com") or a wildcard ("*.example.com").
 * Recommended setup: own a domain and allow "*.yourdomain.in"; moving the backend to another cloud provider is then a DNS change.
 */
public final class EndpointPolicy {
    private EndpointPolicy() {}

    public static List<String> parseAllowed(String csv) {
        List<String> out = new ArrayList<>();
        if (csv == null) return out;
        for (String p : csv.split("[,;\\s]+")) {
            String t = p.trim().toLowerCase(Locale.ROOT);
            if (!t.isEmpty()) out.add(t);
        }
        return out;
    }

    public static String hostOf(String url) {
        try {
            String h = new URI(url.trim()).getHost();
            return h == null ? null : h.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean isAllowed(String url, List<String> allowed) {
        if (url == null || url.length() > 200 || allowed == null || allowed.isEmpty()) return false;
        URI u;
        try { u = new URI(url.trim()); } catch (URISyntaxException e) { return false; }
        if (!"https".equalsIgnoreCase(u.getScheme())) return false;
        if (u.getRawUserInfo() != null || u.getRawFragment() != null || u.getRawQuery() != null) return false;
        String host = u.getHost();
        if (host == null) return false;
        host = host.toLowerCase(Locale.ROOT);
        int port = u.getPort();
        if (port != -1 && port != 443) return false;
        if (host.indexOf(':') >= 0 || host.matches("[0-9.]+") || host.equals("localhost") || !host.contains(".")
                || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".localhost")) return false;
        for (String a : allowed) {
            if (a.startsWith("*.")) {
                String suffix = a.substring(1);                       // ".example.com"
                if (host.endsWith(suffix) && host.length() > suffix.length()) return true;
            } else if (host.equals(a)) {
                return true;
            }
        }
        return false;
    }

    /** Keeps only allowed URLs, de-duplicated, original order, at most {@code max}. */
    public static List<String> sanitize(List<String> candidates, List<String> allowed, int max) {
        Set<String> seen = new LinkedHashSet<>();
        if (candidates != null) {
            for (String c : candidates) {
                if (c == null) continue;
                String t = c.trim();
                if (isAllowed(t, allowed) && seen.size() < max) seen.add(t);
            }
        }
        return new ArrayList<>(seen);
    }
}
