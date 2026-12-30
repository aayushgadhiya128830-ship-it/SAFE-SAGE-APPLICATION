package com.safesage.user.risk;

import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.security.KeyStore;
import java.util.*;
import javax.net.ssl.*;

public class LinkIntelTest {
  static int pass = 0, fail = 0;
  static void ok(String n, boolean c, String info) { if (c) pass++; else fail++; System.out.println((c ? "PASS " : "FAIL ") + n + (info.isEmpty() ? "" : "   [" + info + "]")); }
  static SSLServerSocket tlsServer(String jks) throws Exception {
    KeyStore ks = KeyStore.getInstance("JKS"); try (FileInputStream f = new FileInputStream(jks)) { ks.load(f, "changeit".toCharArray()); }
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()); kmf.init(ks, "changeit".toCharArray());
    SSLContext c = SSLContext.getInstance("TLS"); c.init(kmf.getKeyManagers(), null, null);
    SSLServerSocket s = (SSLServerSocket) c.getServerSocketFactory().createServerSocket(0);
    Thread t = new Thread(() -> { while (!s.isClosed()) { try (SSLSocket x = (SSLSocket) s.accept()) { x.startHandshake(); } catch (Exception ignored) { } } }); t.setDaemon(true); t.start();
    return s;
  }
  public static void main(String[] a) throws Exception {
    if (a.length > 0 && a[0].equals("live")) { live(); return; }
    LinkIntel.allowPrivateForTests = false;
    for (String ip : new String[]{"127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.4.4", "169.254.169.254", "100.64.0.1", "0.0.0.0", "203.0.113.7", "192.0.2.10", "::1", "fd00::1", "224.0.0.1"}) ok("SSRF guard blocks " + ip, !LinkIntel.isPublic(ip), "");
    for (String ip : new String[]{"8.8.8.8", "1.1.1.1", "140.82.112.3"}) ok("public address allowed " + ip, LinkIntel.isPublic(ip), "");
    SSLServerSocket good = tlsServer("leaf_good.jks"), self = tlsServer("selfsig.jks"), exp = tlsServer("leaf_expired.jks"), mis = tlsServer("leaf_mismatch.jks"), directExp = tlsServer("directexp.jks");
    LinkIntel.Tls t = LinkIntel.probeTls("localhost", good.getLocalPort(), 5000);
    ok("CA-signed valid certificate accepted", t.reachable && t.chainValid && t.hostMatch && t.protocol.startsWith("TLSv1"), t.protocol + " daysToExpiry=" + t.daysToExpiry + " keyBits=" + t.keyBits);
    t = LinkIntel.probeTls("localhost", self.getLocalPort(), 5000);
    ok("self-signed untrusted certificate rejected", !t.chainValid && "untrusted".equals(t.chainProblem) && t.selfSigned && t.haveCert, "problem=" + t.chainProblem + " selfSigned=" + t.selfSigned);
    t = LinkIntel.probeTls("localhost", exp.getLocalPort(), 5000);
    ok("CA-signed EXPIRED certificate rejected as expired (real JSSE exception)", !t.chainValid && "expired".equals(t.chainProblem), "problem=" + t.chainProblem + " daysToExpiry=" + t.daysToExpiry);
    t = LinkIntel.probeTls("localhost", directExp.getLocalPort(), 5000);
    ok("expired cert the platform trusts DIRECTLY is still flagged expired (defence in depth)", !t.chainValid && "expired".equals(t.chainProblem), "problem=" + t.chainProblem);
    t = LinkIntel.probeTls("localhost", mis.getLocalPort(), 5000);
    ok("hostname mismatch detected", t.chainValid && !t.hostMatch, "subject=" + t.subject);
    ServerSocket closed = new ServerSocket(0); int dead = closed.getLocalPort(); closed.close();
    t = LinkIntel.probeTls("localhost", dead, 2000);
    ok("connection refused -> not reachable, no certificate", !t.reachable && !t.haveCert && t.error != null, t.error);
    ServerSocket silent = new ServerSocket(0); new Thread(() -> { try { silent.accept(); Thread.sleep(5000); } catch (Exception ignored) { } }).start();
    long t0 = System.currentTimeMillis(); t = LinkIntel.probeTls("localhost", silent.getLocalPort(), 1200);
    ok("silent server -> bounded timeout, never reported valid", !t.reachable && !t.chainValid && System.currentTimeMillis() - t0 < 4000, t.error + " in " + (System.currentTimeMillis() - t0) + " ms");
    ok("wildcard matches exactly one label", LinkIntel.nameMatches("*.example.com", "www.example.com") && !LinkIntel.nameMatches("*.example.com", "a.b.example.com") && !LinkIntel.nameMatches("*.example.com", "example.com") && !LinkIntel.nameMatches("*.example.com", "evilexample.com"), "");
    ok("no partial wildcard", !LinkIntel.nameMatches("w*.example.com", "www.example.com"), "");
    String f1 = "{\"ldhName\":\"example.com\",\"events\":[{\"eventAction\":\"last changed\",\"eventDate\":\"2024-08-14T07:01:34Z\"},{\"eventAction\":\"registration\",\"eventDate\":\"1995-08-14T04:00:00Z\"}]}";
    ok("RDAP registration date parsed", "1995-08-14T04:00:00Z".equals(LinkIntel.parseRegistrationDate(f1)) && "2025-11-20T10:00:00Z".equals(LinkIntel.parseRegistrationDate("{\"events\":[{\"eventDate\":\"2025-11-20T10:00:00Z\",\"eventAction\":\"registration\"}]}")), "");
    ok("RDAP without registration event -> null (no invented date)", LinkIntel.parseRegistrationDate("{\"events\":[{\"eventAction\":\"expiration\",\"eventDate\":\"2030-01-01T00:00:00Z\"}]}") == null && LinkIntel.parseRegistrationDate("garbage") == null && LinkIntel.parseRegistrationDate(null) == null, "");
    ok("registrable domain heuristic", "sbi-kyc.co.in".equals(LinkIntel.registrableDomain("login.sbi-kyc.co.in")) && "example.com".equals(LinkIntel.registrableDomain("a.b.example.com")) && "example.co.uk".equals(LinkIntel.registrableDomain("www.example.co.uk")), "");
    LinkIntel.allowPrivateForTests = true; LinkIntel.controlHost = "localhost";
    HttpServer rdap = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    rdap.createContext("/domain/", ex -> { String body = "{\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"" + java.time.LocalDate.now().minusDays(5) + "T00:00:00Z\"}]}"; byte[] b = body.getBytes(); ex.sendResponseHeaders(200, b.length); ex.getResponseBody().write(b); ex.close(); });
    rdap.start(); LinkIntel.rdapBase = "http://127.0.0.1:" + rdap.getAddress().getPort() + "/domain/";
    LinkIntel.tlsPort = good.getLocalPort();
    RiskResult r = RiskEngine.analyzeUrl("https://localhost/index"); LinkIntel.deepCheck("https://localhost/index", r);
    ok("deepCheck: 5-day-old domain + valid cert -> score raised, status COMPLETE", r.status.equals("COMPLETE") && r.score >= 25 && r.checksRun.size() >= 3, "score=" + r.score + " verdict=" + r.verdict);
    LinkIntel.tlsPort = self.getLocalPort();
    r = RiskEngine.analyzeUrl("https://localhost/login"); LinkIntel.deepCheck("https://localhost/login", r);
    ok("deepCheck: self-signed cert -> SUSPICIOUS with HIGH evidence", r.verdict == RiskResult.Verdict.SUSPICIOUS && r.evidence.stream().anyMatch(e -> e.severity.equals("HIGH") && e.text.contains("SELF-SIGNED")), "score=" + r.score);
    rdap.stop(0); LinkIntel.rdapBase = "http://127.0.0.1:1/domain/"; LinkIntel.tlsPort = good.getLocalPort();
    r = RiskEngine.analyzeUrl("https://localhost/"); LinkIntel.deepCheck("https://localhost/", r);
    ok("deepCheck: RDAP unavailable -> PARTIAL + INCONCLUSIVE (never 'no indicators')", r.status.equals("PARTIAL") && r.verdict == RiskResult.Verdict.INCONCLUSIVE && r.checksSkipped.stream().anyMatch(s -> s.startsWith("Domain age unavailable")), "verdict=" + r.verdict);
    LinkIntel.allowPrivateForTests = false;
    r = RiskEngine.analyzeUrl("https://127.0.0.1/"); LinkIntel.deepCheck("https://127.0.0.1/", r);
    ok("deepCheck refuses a private IP (no connection attempted)", r.evidence.stream().anyMatch(e -> e.text.contains("private / reserved")) && r.verdict != RiskResult.Verdict.NO_INDICATORS, "verdict=" + r.verdict);
    LinkIntel.allowPrivateForTests = true;
    HttpServer sh = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    sh.createContext("/a", ex -> { ex.getResponseHeaders().add("Location", "/b"); ex.sendResponseHeaders(301, -1); ex.close(); });
    sh.createContext("/b", ex -> { ex.getResponseHeaders().add("Location", "http://final.example/kyc/login"); ex.sendResponseHeaders(302, -1); ex.close(); });
    sh.createContext("/loop", ex -> { ex.getResponseHeaders().add("Location", "/loop"); ex.sendResponseHeaders(302, -1); ex.close(); });
    sh.createContext("/dead", ex -> { ex.sendResponseHeaders(404, -1); ex.close(); });
    sh.start(); String base = "http://localhost:" + sh.getAddress().getPort(); LinkIntel.extraShorteners = new HashSet<>(Arrays.asList("localhost"));
    LinkIntel.Expansion e = LinkIntel.expand(base + "/a");
    ok("short link expanded across 2 redirects", "http://final.example/kyc/login".equals(e.finalUrl) && e.hops == 2, e.finalUrl + " hops=" + e.hops);
    e = LinkIntel.expand(base + "/loop"); ok("redirect loop is bounded", e.error != null && e.error.contains("too many"), e.error);
    e = LinkIntel.expand(base + "/dead"); ok("non-redirect shortener answer reported honestly", e.error != null && e.error.contains("no redirect"), e.error);
    r = RiskEngine.analyzeUrl(base + "/a"); LinkIntel.rdapBase = "http://127.0.0.1:1/domain/"; LinkIntel.deepCheck(base + "/a", r);
    ok("deepCheck scores the DESTINATION after expansion", r.evidence.stream().anyMatch(x -> x.text.startsWith("Short link expanded")), "score=" + r.score + " verdict=" + r.verdict);
    sh.stop(0);
    System.out.println("\n" + pass + " passed, " + fail + " failed"); System.exit(fail == 0 ? 0 : 1);
  }
  static void live() throws Exception {
    LinkIntel.controlHost = "github.com";
    for (String h : new String[]{"github.com", "api.anthropic.com"}) {
      LinkIntel.Tls t = LinkIntel.probeTls(h, 443, 8000);
      ok("LIVE " + h + ": TLS handshake validated, hostname matches", t.reachable && t.chainValid && t.hostMatch, t.protocol + ", issuer=" + (t.issuer.length() > 55 ? t.issuer.substring(0, 55) : t.issuer));
    }
    LinkIntel.DnsResult nx = LinkIntel.resolve("this-domain-should-not-exist-9f3a1c7.invalid");
    ok("LIVE nonexistent domain -> NXDOMAIN (control lookup works)", "NXDOMAIN".equals(nx.error) && !nx.noNetwork, nx.error);
    LinkIntel.Rdap r = LinkIntel.lookupAge("github.com");
    ok("LIVE RDAP (rdap.org not reachable from this sandbox) -> reported unavailable, not a result", r.error != null, r.error);
    System.out.println("\n" + pass + " passed, " + fail + " failed"); System.exit(fail == 0 ? 0 : 1);
  }
}
