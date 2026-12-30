package com.safesage.user.risk;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.GregorianCalendar;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Real network checks for a link: DNS, TLS certificate (validated against the system trust store),
 * domain age (RDAP) and short-link expansion. Every check reports whether it actually completed.
 * A check that fails to run is recorded as NOT verified and never counts as "clean". Pure Java.
 *
 * Privacy / safety: only runs when the user taps "Deep check". It never sends data to the suspect site
 * beyond a TLS handshake (and one HEAD request to a known URL shortener), refuses private / internal
 * addresses (SSRF guard) and only uses port 443.
 */
public final class LinkIntel {
    private LinkIntel() {}

    // ---- test hooks (never reachable from user input)
    static boolean allowPrivateForTests = false;
    static String rdapBase = "https://rdap.org/domain/";
    static String controlHost = "www.google.com";
    static int tlsPort = 443;
    static Set<String> extraShorteners = new HashSet<>();

    static final int TIMEOUT_MS = 6000;

    // ===================================================================== public entry point

    /** Runs all network checks and updates {@code base} in place (score, evidence, verdict, status). */
    public static void deepCheck(String url, RiskResult base) {
        String raw = url == null ? "" : url.trim();
        String host = RiskEngine.hostOf(raw);
        if (host.isEmpty()) return;
        base.engine = base.engine + " + network checks";
        int failed = 0;

        // ---- 0) expand a short link (contacts only the shortener)
        String shownUrl = raw;
        if (RiskEngine.isShortener(host) || extraShorteners.contains(host)) {
            Expansion ex = expand(raw);
            if (ex.finalUrl != null && !ex.finalUrl.equals(raw)) {
                RiskResult dest = RiskEngine.analyzeUrl(ex.finalUrl);
                base.addEvidence("NETWORK", "INFO", "Short link expanded in " + ex.hops + " hop(s) to " + cut(ex.finalUrl, 70));
                for (RiskResult.Evidence e : dest.evidence) if (!"INFO".equals(e.severity)) base.addEvidence(e.source, e.severity, "Destination: " + e.text);
                base.score = Math.max(0, Math.min(100, dest.score + (ex.hops > 2 ? 5 : 0)));
                base.checksRun.add("Short-link expansion (" + ex.hops + " hop(s))");
                shownUrl = ex.finalUrl;
                host = RiskEngine.hostOf(shownUrl);
            } else {
                failed++;
                String why = ex.error == null ? "no redirect" : ex.error;
                base.checksSkipped.add("Short-link expansion failed: " + why);
                base.addEvidence("NETWORK", "MEDIUM", "Could not expand the short link (" + why + "): destination unknown");
            }
        }
        base.checksSkipped.removeIf(s -> s.startsWith("Domain age (needs") || s.startsWith("TLS certificate validity (use") || s.startsWith("DNS resolution (use"));

        boolean https = "https".equals(RiskEngine.schemeOf(shownUrl));
        boolean ipHost = host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");

        // ---- 1) DNS
        boolean reachable = true;
        if (ipHost) {
            base.addEvidence("NETWORK", "INFO", "Host is an IP address; DNS not applicable");
            if (!isPublic(host)) { base.addEvidence("NETWORK", "HIGH", "IP address is private / reserved: no network check was made"); reachable = false; }
        } else {
            DnsResult d = resolve(host);
            if (d.error != null && d.noNetwork) {
                failed++; reachable = false;
                base.checksSkipped.add("DNS resolution failed to run: " + d.error);
                base.addEvidence("NETWORK", "INFO", "DNS check not performed (no working DNS / network)");
            } else if (d.error != null) {
                reachable = false;
                base.checksRun.add("DNS resolution (completed)");
                base.addEvidence("NETWORK", "MEDIUM", "Domain does not resolve (no DNS record). Dead or mistyped domains are common in phishing");
                base.score = Math.min(100, base.score + 30);
            } else {
                base.checksRun.add("DNS resolution (completed)");
                base.addEvidence("NETWORK", "INFO", "Resolves to " + d.addrs);
                if (d.private_) {
                    reachable = false;
                    base.score = Math.min(100, base.score + 40);
                    base.addEvidence("NETWORK", "HIGH", "Domain points to a private / internal address (suspicious; no connection was made)");
                }
            }
        }

        // ---- 2) TLS
        if (!https) {
            base.addEvidence("NETWORK", "INFO", "TLS check skipped: link is not https");
            base.checksSkipped.add("TLS certificate (link is not https)");
        } else if (!reachable || ipHost) {
            failed++;
            base.checksSkipped.add("TLS certificate not checked (host not reachable / not allowed)");
        } else {
            Tls t = probeTls(host, tlsPort, TIMEOUT_MS);
            applyTls(base, t, host);
            if (!t.reachable && !t.haveCert) failed++;
        }

        // ---- 3) domain age (RDAP). The suspect site itself is NOT contacted.
        if (!ipHost) {
            Rdap r = lookupAge(host);
            if (r.error != null) {
                failed++;
                base.checksSkipped.add("Domain age unavailable: " + r.error);
                base.addEvidence("NETWORK", "INFO", "Domain age could not be determined (" + r.error + ")");
            } else {
                base.checksRun.add("Domain age via RDAP (completed, source " + r.source + ")");
                String when = r.registeredOn;
                if (r.ageDays < 7) { base.score = Math.min(100, base.score + 35); base.addEvidence("NETWORK", "HIGH", "Domain registered only " + r.ageDays + " day(s) ago (" + when + ")"); }
                else if (r.ageDays < 30) { base.score = Math.min(100, base.score + 25); base.addEvidence("NETWORK", "MEDIUM", "Domain registered " + r.ageDays + " days ago (" + when + ")"); }
                else if (r.ageDays < 90) { base.score = Math.min(100, base.score + 10); base.addEvidence("NETWORK", "LOW", "Domain is fairly new: registered " + r.ageDays + " days ago (" + when + ")"); }
                else base.addEvidence("NETWORK", "INFO", "Domain registered " + r.ageDays + " days ago (" + when + ")");
            }
        }
        finalizeVerdict(base, failed);
    }

    /** Merges one external threat-intelligence answer. Statuses come from the source itself; nothing is assumed. */
    public static void applyIntelSource(RiskResult r, String name, String status, String detail, String retrievedAt) {
        String d = detail == null || detail.isEmpty() ? "" : " (" + detail + ")";
        String when = retrievedAt == null || retrievedAt.isEmpty() ? "" : " [retrieved " + retrievedAt + "]";
        if ("malicious".equals(status)) {
            r.addEvidence("EXTERNAL_INTEL", "HIGH", name + " lists this URL as malicious" + d + when);
            r.checksRun.add(name + " lookup (completed)");
            r.score = Math.max(r.score, 90);
            r.level = RiskLevel.fromScore(r.score);
            r.verdict = RiskResult.Verdict.CONFIRMED_THREAT;
            r.confidence = "HIGH";
        } else if ("not_listed".equals(status)) {
            r.addEvidence("EXTERNAL_INTEL", "INFO", "Not listed by " + name + d + " - this is not a guarantee of safety" + when);
            r.checksRun.add(name + " lookup (completed)");
        } else if ("not_configured".equals(status)) {
            r.checksSkipped.add(name + ": not configured on the server");
        } else {
            r.checksSkipped.add(name + " unavailable" + d);
            r.status = "PARTIAL";
        }
    }

    static void finalizeVerdict(RiskResult r, int failedChecks) {
        r.level = RiskLevel.fromScore(r.score);
        r.finishedAt = System.currentTimeMillis();
        r.status = failedChecks > 0 ? "PARTIAL" : "COMPLETE";
        if (r.verdict == RiskResult.Verdict.CONFIRMED_THREAT) return;
        if (r.level != RiskLevel.LOW) {
            r.verdict = RiskResult.Verdict.SUSPICIOUS;
            r.confidence = r.score >= 60 ? "HIGH" : "MEDIUM";
        } else if (failedChecks > 0) {
            r.verdict = RiskResult.Verdict.INCONCLUSIVE;
            r.confidence = "LOW";
        } else {
            r.verdict = RiskResult.Verdict.NO_INDICATORS;
            r.confidence = "MEDIUM";
        }
        r.explanation = r.verdict == RiskResult.Verdict.NO_INDICATORS
                ? "DNS, certificate and domain-age checks completed with no indicators. Reputation / blocklist sources were not consulted, so this is not proof of safety."
                : r.verdict == RiskResult.Verdict.INCONCLUSIVE
                ? failedChecks + " network check(s) could not be completed, so the result is inconclusive."
                : "Suspicious based on " + r.evidence.size() + " piece(s) of evidence. Verify independently.";
    }

    // ===================================================================== address safety (SSRF guard)

    /** True only for globally routable addresses. */
    public static boolean isPublic(String hostOrIp) {
        try {
            for (InetAddress a : InetAddress.getAllByName(hostOrIp)) if (!isPublic(a)) return false;
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean isPublic(InetAddress a) {
        if (allowPrivateForTests) return true;
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress() || a.isMulticastAddress()) return false;
        byte[] b = a.getAddress();
        if (b.length == 4) {
            int b0 = b[0] & 0xff, b1 = b[1] & 0xff, b2 = b[2] & 0xff;
            if (b0 == 0 || b0 >= 240) return false;
            if (b0 == 100 && b1 >= 64 && b1 <= 127) return false;                    // CGNAT
            if (b0 == 192 && b1 == 0 && b2 == 0) return false;                      // IETF protocol
            if (b0 == 192 && b1 == 0 && b2 == 2) return false;                      // TEST-NET-1
            if (b0 == 198 && b1 == 51 && b2 == 100) return false;                   // TEST-NET-2
            if (b0 == 203 && b1 == 0 && b2 == 113) return false;                    // TEST-NET-3
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false;                  // benchmarking
        } else if (b.length == 16) {
            if ((b[0] & 0xfe) == 0xfc) return false;                                // unique local fc00::/7
        }
        return true;
    }

    // ===================================================================== DNS

    static final class DnsResult {
        String error; boolean noNetwork; boolean private_; String addrs = "";
    }

    static DnsResult resolve(String host) {
        DnsResult d = new DnsResult();
        try {
            InetAddress[] all = InetAddress.getAllByName(host);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < all.length && i < 3; i++) {
                if (i > 0) sb.append(", ");
                sb.append(all[i].getHostAddress());
                if (!isPublic(all[i])) d.private_ = true;
            }
            d.addrs = sb.toString();
        } catch (UnknownHostException e) {
            // Distinguish "domain does not exist" from "our DNS / network is broken" with a control lookup
            try { InetAddress.getByName(controlHost); d.error = "NXDOMAIN"; }
            catch (UnknownHostException e2) { d.error = "control lookup of " + controlHost + " also failed"; d.noNetwork = true; }
        } catch (Exception e) {
            d.error = e.getClass().getSimpleName(); d.noNetwork = true;
        }
        return d;
    }

    // ===================================================================== TLS

    static final class Tls {
        boolean reachable; String error;
        boolean chainValid; String chainProblem;   // expired | not_yet_valid | untrusted | other
        boolean hostMatch; boolean selfSigned;
        String protocol = "", subject = "", issuer = "", sigAlg = "";
        long daysToExpiry, ageDays; int keyBits; String notAfter = "", notBefore = "";
        boolean haveCert;
    }

    private static X509TrustManager defaultTrustManager() throws Exception {
        TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        f.init((KeyStore) null);
        for (TrustManager tm : f.getTrustManagers()) if (tm instanceof X509TrustManager) return (X509TrustManager) tm;
        throw new IllegalStateException("no X509TrustManager");
    }

    /**
     * Performs a TLS handshake only. The trust manager DELEGATES to the platform trust store (it never accepts an
     * invalid chain); it merely records the chain and the reason so a failed handshake can still be explained.
     */
    static Tls probeTls(String host, int port, int timeoutMs) {
        Tls t = new Tls();
        final X509Certificate[][] captured = new X509Certificate[1][];
        final Exception[] problem = new Exception[1];
        try {
            final X509TrustManager def = defaultTrustManager();
            X509TrustManager rec = new X509TrustManager() {
                @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { def.checkClientTrusted(c, a); }
                @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
                    captured[0] = c;
                    try { def.checkServerTrusted(c, a); } catch (CertificateException e) { problem[0] = e; throw e; }
                }
                @Override public X509Certificate[] getAcceptedIssuers() { return def.getAcceptedIssuers(); }
            };
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{rec}, null);
            Socket raw = new Socket();
            try {
                raw.connect(new InetSocketAddress(host, port), timeoutMs);
                raw.setSoTimeout(timeoutMs);
                SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true);
                SSLParameters sp = s.getSSLParameters();
                if (!host.matches("^[0-9.]+$") && !host.contains(":")) sp.setServerNames(Collections.singletonList(new SNIHostName(host)));
                s.setSSLParameters(sp);
                s.startHandshake();
                t.reachable = true;
                t.chainValid = true;
                t.protocol = s.getSession().getProtocol();
                java.security.cert.Certificate[] peer = s.getSession().getPeerCertificates();
                if (peer.length > 0 && peer[0] instanceof X509Certificate) {
                    X509Certificate leaf = (X509Certificate) peer[0];
                    fillCert(t, leaf, host);
                    // defence in depth: never rely on the platform alone for the validity period
                    try { leaf.checkValidity(); }
                    catch (CertificateExpiredException e) { t.chainValid = false; t.chainProblem = "expired"; }
                    catch (CertificateNotYetValidException e) { t.chainValid = false; t.chainProblem = "not_yet_valid"; }
                }
                s.close();
            } finally {
                try { raw.close(); } catch (Exception ignored) { }
            }
        } catch (javax.net.ssl.SSLException e) {
            t.reachable = captured[0] != null;      // got far enough to receive a certificate
            t.chainValid = false;
            t.error = shorten(e);
            t.chainProblem = classify(problem[0] != null ? problem[0] : e);
            if (captured[0] != null && captured[0].length > 0) {
                fillCert(t, captured[0][0], host);
                // the certificate's own dates are authoritative for expiry, whatever text the platform produced
                try { captured[0][0].checkValidity(); }
                catch (CertificateExpiredException x) { t.chainProblem = "expired"; }
                catch (CertificateNotYetValidException x) { t.chainProblem = "not_yet_valid"; }
            }
        } catch (java.net.SocketTimeoutException e) {
            t.error = "timed out after " + timeoutMs + " ms";
        } catch (Exception e) {
            t.error = shorten(e);
        }
        return t;
    }

    private static String shorten(Throwable e) {
        String m = e.getMessage();
        return e.getClass().getSimpleName() + (m == null ? "" : ": " + cut(m, 80));
    }

    static String classify(Throwable e) {
        // pass 1: validity period problems anywhere in the cause chain (they are wrapped by CertPathValidatorException)
        for (Throwable x = e; x != null; x = x.getCause()) {
            if (x instanceof CertificateExpiredException) return "expired";
            if (x instanceof CertificateNotYetValidException) return "not_yet_valid";
            String m = String.valueOf(x.getMessage()).toLowerCase(Locale.ROOT);
            if (m.contains("notafter") || m.contains("certificate expired") || m.contains("has expired")) return "expired";
            if (m.contains("not yet valid") || m.contains("notbefore")) return "not_yet_valid";
        }
        // pass 2: trust problems
        for (Throwable x = e; x != null; x = x.getCause()) {
            String m = String.valueOf(x.getMessage()).toLowerCase(Locale.ROOT);
            if (x instanceof CertPathValidatorException || m.contains("trust anchor") || m.contains("unable to find valid certification path") || m.contains("self-signed") || m.contains("self signed")) return "untrusted";
        }
        return "other";
    }

    private static void fillCert(Tls t, X509Certificate c, String host) {
        t.haveCert = true;
        t.subject = c.getSubjectX500Principal().getName();
        t.issuer = c.getIssuerX500Principal().getName();
        t.selfSigned = c.getSubjectX500Principal().equals(c.getIssuerX500Principal());
        t.sigAlg = c.getSigAlgName();
        long now = System.currentTimeMillis();
        t.daysToExpiry = (c.getNotAfter().getTime() - now) / 86400000L;
        t.ageDays = (now - c.getNotBefore().getTime()) / 86400000L;
        t.notAfter = c.getNotAfter().toString();
        t.notBefore = c.getNotBefore().toString();
        PublicKey k = c.getPublicKey();
        if (k instanceof RSAPublicKey) t.keyBits = ((RSAPublicKey) k).getModulus().bitLength();
        else if (k instanceof ECPublicKey) t.keyBits = ((ECPublicKey) k).getParams().getOrder().bitLength();
        t.hostMatch = hostMatches(c, host);
    }

    /** RFC 6125 style: SAN dNSName entries (single leftmost wildcard label); CN only when no SAN exists. */
    public static boolean hostMatches(X509Certificate c, String host) {
        String h = host.toLowerCase(Locale.ROOT);
        boolean sawDns = false;
        try {
            Collection<List<?>> sans = c.getSubjectAlternativeNames();
            if (sans != null) for (List<?> e : sans) {
                if (e.size() < 2) continue;
                int type = ((Integer) e.get(0));
                String v = String.valueOf(e.get(1)).toLowerCase(Locale.ROOT);
                if (type == 2) { sawDns = true; if (nameMatches(v, h)) return true; }
                if (type == 7 && v.equals(h)) return true;
            }
        } catch (Exception ignored) { }
        if (!sawDns) {
            Matcher m = Pattern.compile("(?i)CN=([^,]+)").matcher(c.getSubjectX500Principal().getName());
            if (m.find()) return nameMatches(m.group(1).toLowerCase(Locale.ROOT), h);
        }
        return false;
    }

    static boolean nameMatches(String pattern, String host) {
        if (pattern.equals(host)) return true;
        if (pattern.startsWith("*.") && pattern.indexOf('*', 1) < 0) {
            String suffix = pattern.substring(1);                       // ".example.com"
            if (host.endsWith(suffix)) {
                String left = host.substring(0, host.length() - suffix.length());
                return !left.isEmpty() && left.indexOf('.') < 0;        // exactly one label
            }
        }
        return false;
    }

    private static void applyTls(RiskResult r, Tls t, String host) {
        if (!t.reachable && !t.haveCert) {
            r.checksSkipped.add("TLS certificate: handshake could not be completed (" + t.error + ")");
            r.addEvidence("NETWORK", "MEDIUM", "TLS handshake failed: " + t.error);
            r.score = Math.min(100, r.score + 10);
            return;
        }
        r.checksRun.add("TLS certificate validation against the system trust store (completed)");
        if (!t.chainValid) {
            String why = "expired".equals(t.chainProblem) ? "the certificate has EXPIRED"
                    : "not_yet_valid".equals(t.chainProblem) ? "the certificate is not valid yet"
                    : "untrusted".equals(t.chainProblem) ? (t.selfSigned ? "the certificate is SELF-SIGNED" : "the certificate is not issued by a trusted authority")
                    : "the certificate chain is invalid";
            r.addEvidence("NETWORK", "HIGH", "Certificate rejected: " + why + (t.haveCert ? " (issuer " + cut(t.issuer, 50) + ")" : ""));
            r.score = Math.min(100, r.score + 40);
        } else {
            r.addEvidence("NETWORK", "INFO", "Valid certificate chain (" + t.protocol + "), issuer " + cut(t.issuer, 60) + ", expires in " + t.daysToExpiry + " days");
        }
        if (t.haveCert) {
            if (!t.hostMatch) {
                r.addEvidence("NETWORK", "HIGH", "Certificate does not match the domain " + host + " (issued to " + cut(t.subject, 60) + ")");
                r.score = Math.min(100, r.score + 40);
            }
            if (t.chainValid && t.protocol != null && (t.protocol.equals("TLSv1") || t.protocol.equals("TLSv1.1") || t.protocol.startsWith("SSL"))) {
                r.addEvidence("NETWORK", "MEDIUM", "Weak protocol negotiated: " + t.protocol);
                r.score = Math.min(100, r.score + 10);
            }
            if (t.keyBits > 0 && t.keyBits < 2048 && t.sigAlg.toUpperCase(Locale.ROOT).contains("RSA")) {
                r.addEvidence("NETWORK", "MEDIUM", "Weak RSA key (" + t.keyBits + " bits)");
                r.score = Math.min(100, r.score + 8);
            }
            String sa = t.sigAlg.toUpperCase(Locale.ROOT);
            if (sa.contains("MD5") || sa.startsWith("SHA1")) {
                r.addEvidence("NETWORK", "MEDIUM", "Weak certificate signature algorithm (" + t.sigAlg + ")");
                r.score = Math.min(100, r.score + 8);
            }
            if (t.chainValid && t.ageDays >= 0 && t.ageDays < 7) {
                r.addEvidence("NETWORK", "LOW", "Certificate was issued only " + t.ageDays + " day(s) ago (common on brand-new phishing sites, but also on new legitimate ones)");
                r.score = Math.min(100, r.score + 8);
            }
        }
    }

    // ===================================================================== RDAP (domain age)

    static final class Rdap {
        String error; long ageDays; String registeredOn = ""; String source = "rdap.org";
    }

    private static final Set<String> TWO_LEVEL = new HashSet<>(Arrays.asList(
            "co.in", "org.in", "net.in", "ac.in", "gov.in", "nic.in", "res.in", "firm.in", "gen.in", "ind.in", "edu.in",
            "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "com.cn",
            "com.sg", "com.my", "com.pk", "com.bd", "com.np", "co.jp", "co.kr", "com.tr", "com.mx"));

    /** Approximation of the registrable domain (no public-suffix list on Android). */
    public static String registrableDomain(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        String[] p = h.split("\\.");
        if (p.length <= 2) return h;
        String last2 = p[p.length - 2] + "." + p[p.length - 1];
        if (TWO_LEVEL.contains(last2) && p.length >= 3) return p[p.length - 3] + "." + last2;
        return last2;
    }

    static Rdap lookupAge(String host) {
        Rdap r = new Rdap();
        String dom = registrableDomain(host);
        if (!dom.matches("^[a-z0-9.-]{3,253}$")) { r.error = "invalid domain"; return r; }
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URI(rdapBase + dom).toURL().openConnection();
            c.setConnectTimeout(TIMEOUT_MS);
            c.setReadTimeout(TIMEOUT_MS);
            c.setRequestProperty("Accept", "application/rdap+json, application/json");
            c.setRequestProperty("User-Agent", "SafeSage/2.0");
            int code = c.getResponseCode();
            if (code == 404) { r.error = "no RDAP record for " + dom + " (the registry may not support RDAP)"; return r; }
            if (code == 429) { r.error = "RDAP rate limit reached"; return r; }
            if (code != 200) { r.error = "RDAP returned HTTP " + code; return r; }
            String body = readAll(c.getInputStream(), 200000);
            String date = parseRegistrationDate(body);
            if (date == null) { r.error = "no registration date in the RDAP answer"; return r; }
            long days = daysSince(date);
            if (days < 0) { r.error = "unreadable registration date"; return r; }
            r.ageDays = days;
            r.registeredOn = date.substring(0, 10);
            return r;
        } catch (java.net.SocketTimeoutException e) {
            r.error = "RDAP timed out";
        } catch (Exception e) {
            r.error = "RDAP request failed (" + e.getClass().getSimpleName() + ")";
        } finally {
            if (c != null) c.disconnect();
        }
        return r;
    }

    /** Finds the "registration" event date in an RDAP domain object. */
    public static String parseRegistrationDate(String json) {
        if (json == null) return null;
        Matcher obj = Pattern.compile("\\{[^{}]*\\}").matcher(json);
        while (obj.find()) {
            String o = obj.group();
            if (!Pattern.compile("\"eventAction\"\\s*:\\s*\"registration\"").matcher(o).find()) continue;
            Matcher d = Pattern.compile("\"eventDate\"\\s*:\\s*\"(\\d{4}-\\d{2}-\\d{2}[^\"]*)\"").matcher(o);
            if (d.find()) return d.group(1);
        }
        return null;
    }

    /** Whole days between an ISO date (yyyy-mm-dd...) and now, or -1. */
    static long daysSince(String iso) {
        try {
            int y = Integer.parseInt(iso.substring(0, 4)), m = Integer.parseInt(iso.substring(5, 7)), d = Integer.parseInt(iso.substring(8, 10));
            GregorianCalendar g = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
            g.clear();
            g.set(y, m - 1, d);
            long diff = System.currentTimeMillis() - g.getTimeInMillis();
            return diff < -86400000L ? -1 : Math.max(0, diff / 86400000L);
        } catch (Exception e) {
            return -1;
        }
    }

    private static String readAll(InputStream in, int max) throws java.io.IOException {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n, total = 0;
        while ((n = in.read(buf)) > 0 && total < max) { bo.write(buf, 0, n); total += n; }
        return bo.toString("UTF-8");
    }

    // ===================================================================== short-link expansion

    static final class Expansion {
        String finalUrl; int hops; String error;
    }

    /** Follows redirects ONE hop at a time and only while the current host is a known shortener. */
    static Expansion expand(String url) {
        Expansion ex = new Expansion();
        String cur = url;
        for (int hop = 0; hop < 5; hop++) {
            String host = RiskEngine.hostOf(cur);
            if (!(RiskEngine.isShortener(host) || extraShorteners.contains(host))) { ex.finalUrl = cur; return ex; }
            if (!isPublic(host)) { ex.error = "shortener host is not a public address"; return ex; }
            if (!allowPrivateForTests) cur = cur.replaceFirst("(?i)^http://", "https://");        // every shortener supports TLS; cleartext is disabled in this app
            HttpURLConnection c = null;
            try {
                c = (HttpURLConnection) new URI(cur).toURL().openConnection();
                c.setInstanceFollowRedirects(false);
                c.setConnectTimeout(TIMEOUT_MS);
                c.setReadTimeout(TIMEOUT_MS);
                c.setRequestMethod("HEAD");
                c.setRequestProperty("User-Agent", "SafeSage/2.0");
                int code = c.getResponseCode();
                String loc = c.getHeaderField("Location");
                if (code >= 300 && code < 400 && loc != null) {
                    String next = new URI(cur).resolve(loc).toString();
                    if (!next.matches("(?i)^https?://.*")) { ex.error = "redirect to a non-web scheme"; return ex; }
                    cur = next;
                    ex.hops = hop + 1;
                    ex.finalUrl = cur;
                    continue;
                }
                ex.finalUrl = cur;
                if (hop == 0) ex.error = "no redirect (HTTP " + code + ")";
                return ex;
            } catch (java.net.SocketTimeoutException e) {
                ex.error = "timed out"; return ex;
            } catch (Exception e) {
                ex.error = e.getClass().getSimpleName(); return ex;
            } finally {
                if (c != null) c.disconnect();
            }
        }
        ex.error = "too many redirects";
        return ex;
    }

    private static String cut(String s, int n) { return s == null ? "" : s.length() <= n ? s : s.substring(0, n) + "..."; }
}
