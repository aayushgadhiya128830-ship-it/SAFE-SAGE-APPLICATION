package com.safesage.user.network;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.user.R;
import com.safesage.user.network.resilience.ChainRunner;
import com.safesage.user.security.AppCheckHelper;
import com.safesage.user.network.resilience.CircuitBreaker;
import com.safesage.user.network.resilience.EndpointPolicy;
import com.safesage.user.network.resilience.FailureCodes;
import com.safesage.user.repositories.AppConfig;
import com.safesage.user.utils.Consent;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;
import com.safesage.user.utils.Prefs;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Random;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Talks ONLY to your backend proxy. No Anthropic key exists in this app. */
public final class AiClient {
    private AiClient() {}

    public interface Callback {
        void onResult(RiskResult r);
        void onError(String message);
    }

    /** One threat-intelligence source as reported by the proxy. */
    public static final class IntelSource {
        public String name = "", status = "", detail = "", checkedAt = "";
    }

    public interface IntelCallback {
        void onResult(List<IntelSource> sources, String retrievedAt);
        void onError(String message);
    }

    public interface TextCallback {
        void onReply(String reply);
        void onError(String message);
    }

    private static final ExecutorService IO = Executors.newFixedThreadPool(2);
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    /** One failover engine for the whole app: breakers remember endpoint health between scans. */
    private static final ChainRunner CHAIN = new ChainRunner(3, 30000L, 2, CircuitBreaker.SYSTEM,
            ChainRunner.THREAD_SLEEPER, new Random());

    /** Endpoints in the order they are tried: admin-published first, then the built-in one; only allow-listed hosts survive. */
    static List<String> endpoints(Context c) {
        String def = c.getString(R.string.ai_proxy_url).trim();
        List<String> allowed = EndpointPolicy.parseAllowed(c.getString(R.string.ai_proxy_allowed_hosts));
        if (allowed.isEmpty() && !def.isEmpty()) {
            String h = EndpointPolicy.hostOf(def);
            if (h != null) allowed.add(h);
        }
        List<String> candidates = new ArrayList<>(AppConfig.aiProxyUrls);
        if (!def.isEmpty()) candidates.add(def);
        return EndpointPolicy.sanitize(candidates, allowed, 3);
    }

    public static boolean isConfigured(Context c) {
        return AppConfig.aiEnabled && !endpoints(c).isEmpty();
    }

    /** type: text | url | qr | offer */
    public static void analyze(Context ctx, String type, String content, Callback cb) {
        final Context app = ctx.getApplicationContext();
        post(app, type, content, new Raw() {
            @Override public void ok(JSONObject o) {
                try {
                    RiskResult r = parse(o);
                    log(app, true, "");
                    MAIN.post(() -> cb.onResult(r));
                } catch (Exception e) {
                    log(app, false, "invalid response");
                    MAIN.post(() -> cb.onError("Invalid AI response"));
                }
            }
            @Override public void fail(String m) { MAIN.post(() -> cb.onError(m)); }
        });
    }

    public static void coach(Context ctx, String message, TextCallback cb) {
        final Context app = ctx.getApplicationContext();
        post(app, "coach", message, new Raw() {
            @Override public void ok(JSONObject o) {
                String reply = clip(o.optString("reply", ""), 1200);
                if (reply.isEmpty()) { log(app, false, "empty reply"); MAIN.post(() -> cb.onError("Empty AI reply")); }
                else { log(app, true, ""); MAIN.post(() -> cb.onReply(reply)); }
            }
            @Override public void fail(String m) { MAIN.post(() -> cb.onError(m)); }
        });
    }

    /** Asks the proxy to query Safe Browsing / URLhaus / VirusTotal (whichever are configured server-side). */
    public static void intel(Context ctx, String url, IntelCallback cb) {
        final Context app = ctx.getApplicationContext();
        post(app, "intel", url, new Raw() {
            @Override public void ok(JSONObject o) {
                List<IntelSource> out = new java.util.ArrayList<>();
                JSONArray a = o.optJSONArray("sources");
                if (a == null) { MAIN.post(() -> cb.onError("Unexpected intelligence response")); return; }
                for (int i = 0; i < Math.min(6, a.length()); i++) {
                    JSONObject x = a.optJSONObject(i);
                    if (x == null) continue;
                    IntelSource s = new IntelSource();
                    s.name = clip(x.optString("name"), 40);
                    s.status = clip(x.optString("status"), 20);
                    s.detail = clip(x.optString("detail"), 80);
                    s.checkedAt = clip(x.optString("checkedAt"), 30);
                    out.add(s);
                }
                final String when = clip(o.optString("retrievedAt"), 30);
                MAIN.post(() -> cb.onResult(out, when));
            }
            @Override public void fail(String m) { MAIN.post(() -> cb.onError(m)); }
        });
    }

    private interface Raw {
        void ok(JSONObject o);
        void fail(String message);
    }

    private static void post(Context app, String type, String content, Raw raw) {
        if (!AppConfig.aiEnabled) { raw.fail("AI is switched off by the administrator"); return; }
        if (!Consent.online(app)) { raw.fail("Online second opinion is off (allow it in Profile)"); return; }
        final List<String> eps = endpoints(app);
        if (eps.isEmpty()) { raw.fail("AI is not configured"); return; }
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) { raw.fail("Not signed in"); return; }
        u.getIdToken(false)
                .addOnSuccessListener(t -> AppCheckHelper.token(ac -> IO.execute(() -> runChain(app, eps, t.getToken(), ac, type, content, raw))))
                .addOnFailureListener(e -> raw.fail("Auth error"));
    }

    private static void runChain(Context app, List<String> eps, final String token, final String appCheck, final String type,
                                 final String content, Raw raw) {
        ChainRunner.Result<JSONObject> r = CHAIN.run(eps, new ChainRunner.Attempt<JSONObject>() {
            @Override public ChainRunner.Outcome<JSONObject> call(String url) { return callOnce(url, token, appCheck, type, content); }
        });
        if (r.ok()) { raw.ok(r.value); return; }
        log(app, false, r.code);                                   // admins see the failure CODE, never the content
        raw.fail(FailureCodes.friendly(r.code, r.retryInMs));
    }

    /** One HTTP exchange with one endpoint. Never throws; classifies the failure for the chain. */
    private static ChainRunner.Outcome<JSONObject> callOnce(String url, String token, String appCheck, String type, String content) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(25000);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            c.setRequestProperty("Authorization", "Bearer " + token);
            if (appCheck != null && !appCheck.isEmpty()) c.setRequestProperty("X-Firebase-AppCheck", appCheck);
            byte[] body = new JSONObject().put("type", type).put("content", content)
                    .toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = c.getOutputStream()) { os.write(body); }
            int code = c.getResponseCode();
            if (code == 200) {
                try { return ChainRunner.Outcome.ok(new JSONObject(read(c.getInputStream()))); }
                catch (Exception e) { return ChainRunner.Outcome.fail(ChainRunner.INVALID_OUTPUT); }
            }
            String errBody = "";
            try { if (c.getErrorStream() != null) errBody = read(c.getErrorStream()); } catch (Exception ignored) { }
            return ChainRunner.Outcome.fail(FailureCodes.codeFor(code, errorCode(errBody)), retryAfterMs(c));
        } catch (java.net.SocketTimeoutException e) {
            return ChainRunner.Outcome.fail(ChainRunner.TIMEOUT);
        } catch (Exception e) {
            return ChainRunner.Outcome.fail(ChainRunner.NETWORK);
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static long retryAfterMs(HttpURLConnection c) {
        try {
            String h = c.getHeaderField("Retry-After");
            return h == null ? 0 : Math.min(600, Long.parseLong(h.trim())) * 1000L;
        } catch (Exception e) {
            return 0;
        }
    }

    private static String errorCode(String body) {
        try { return new JSONObject(body).optString("error", ""); } catch (Exception e) { return ""; }
    }

    private static String read(InputStream in) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n, total = 0;
        while ((n = in.read(buf)) > 0 && total < 65536) { bo.write(buf, 0, n); total += n; }
        return bo.toString("UTF-8");
    }

    /** Validates every field before it reaches the UI. */
    static RiskResult parse(JSONObject o) throws Exception {
        int score = o.optInt("score", -1);
        if (score < 0 || score > 100) throw new Exception("bad score");
        RiskResult r = new RiskResult();
        r.score = score;
        r.level = RiskLevel.fromScore(score);
        r.category = clip(o.optString("category", "General"), 60);
        r.explanation = clip(o.optString("explanation", ""), 600);
        r.source = "ai";
        String conf = o.optString("confidence", "low").toUpperCase(java.util.Locale.ROOT);
        r.confidence = conf.equals("HIGH") || conf.equals("MEDIUM") ? conf : "LOW";
        fill(o.optJSONArray("warnings"), r.warnings);
        fill(o.optJSONArray("actions"), r.actions);
        return r;
    }

    private static void fill(JSONArray a, List<String> out) {
        if (a == null) return;
        for (int i = 0; i < Math.min(8, a.length()); i++) {
            String s = clip(a.optString(i, ""), 200);
            if (!s.isEmpty()) out.add(s);
        }
    }

    private static String clip(String s, int n) {
        s = s == null ? "" : s.trim();
        return s.length() > n ? s.substring(0, n) : s;
    }

    /** Anonymous usage event for admin monitoring (no content, no user id). */
    private static void log(Context app, boolean ok, String error) {
        if (!Prefs.shareStats(app)) return;
        Map<String, Object> m = new HashMap<>();
        m.put("ok", ok);
        m.put("error", error);
        m.put("createdAt", FieldValue.serverTimestamp());
        FirebaseFirestore.getInstance().collection("aiEvents").add(m);
    }
}
