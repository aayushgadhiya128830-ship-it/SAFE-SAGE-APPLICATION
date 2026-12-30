// Run: node tests/appcheck.test.mjs   (uses locally generated RSA keys; no network)
import { verifyAppCheck, appCheckGate, appCheckMode, _resetAppCheckCache, statusReport } from "../worker.js";
let pass = 0, fail = 0;
const ok = (n, c, i = "") => { c ? pass++ : fail++; console.log((c ? "PASS " : "FAIL ") + n + (c || !i ? "" : "  -> " + i)); };
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const NUM = "123456789012", APP = "1:123456789012:android:abcdef";
const kp = async () => crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
const A = await kp(), B = await kp();
const jwkOf = async (k, kid) => ({ ...(await crypto.subtle.exportKey("jwk", k.publicKey)), kid, use: "sig", alg: "RS256" });
const sign = async (k, header, payload) => { const h = b64u(JSON.stringify(header)), p = b64u(JSON.stringify(payload)); const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", k.privateKey, new TextEncoder().encode(h + "." + p)); return `${h}.${p}.${b64u(sig)}`; };
const NOW = 1_800_000_000_000, t = Math.floor(NOW / 1000);
const claims = (o = {}) => ({ iss: `https://firebaseappcheck.googleapis.com/${NUM}`, aud: [`projects/${NUM}`, "projects/safesage"], sub: APP, iat: t - 10, exp: t + 3600, ...o });
const env = { APPCHECK_PROJECT_NUMBER: NUM };
let fetches = 0, jwks = [await jwkOf(A, "kidA")];
const fetchJwks = async () => { fetches++; return { ok: true, json: async () => ({ keys: jwks }) }; };
const deps = () => ({ now: () => NOW, fetch: fetchJwks });
const reset = () => { _resetAppCheckCache(); fetches = 0; jwks = [{ ...(null || {}) }].slice(1); };

_resetAppCheckCache(); jwks = [await jwkOf(A, "kidA")];
const good = await sign(A, { alg: "RS256", kid: "kidA", typ: "JWT" }, claims());
let r = await verifyAppCheck(good, env, deps());
ok("a genuine token verifies and reports the app id", r.ok && r.appId === APP, JSON.stringify(r));
await verifyAppCheck(good, env, deps()); ok("the key set is cached (one fetch for two verifications)", fetches === 1, "fetches=" + fetches);

const cases = [
  ["missing token", undefined, "missing"], ["empty token", "", "missing"], ["garbage", "abc", "malformed"], ["two parts", "a.b", "malformed"],
  ["not base64 json", "xx.yy.zz", "malformed"], ["oversize", "a".repeat(5000), "malformed"],
];
for (const [n, tok, why] of cases) { r = await verifyAppCheck(tok, env, deps()); ok(`rejected: ${n} -> ${why}`, !r.ok && r.reason === why, JSON.stringify(r)); }
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims({ exp: t - 1 })), env, deps()); ok("rejected: expired", !r.ok && r.reason === "expired");
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims({ iat: t + 1000 })), env, deps()); ok("rejected: issued in the future", !r.ok && r.reason === "not_yet_valid");
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims({ iss: "https://evil.example/" + NUM })), env, deps()); ok("rejected: wrong issuer", !r.ok && r.reason === "bad_issuer");
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims({ iss: `https://firebaseappcheck.googleapis.com/999999999999` })), env, deps()); ok("rejected: another project's token", !r.ok && r.reason === "bad_issuer");
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims({ aud: ["projects/other"] })), env, deps()); ok("rejected: wrong audience", !r.ok && r.reason === "bad_audience");
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims({ sub: "" })), env, deps()); ok("rejected: empty subject", !r.ok && r.reason === "malformed");
r = await verifyAppCheck(await sign(A, { alg: "none", kid: "kidA" }, claims()), env, deps()); ok("rejected: alg none", !r.ok && r.reason === "bad_alg");
r = await verifyAppCheck(await sign(A, { alg: "HS256", kid: "kidA" }, claims()), env, deps()); ok("rejected: alg confusion (HS256)", !r.ok && r.reason === "bad_alg");
r = await verifyAppCheck(await sign(B, { alg: "RS256", kid: "kidA" }, claims()), env, deps()); ok("rejected: signed with a different key but claiming kidA", !r.ok && r.reason === "bad_signature");
const tampered = good.split("."); tampered[1] = b64u(JSON.stringify(claims({ sub: "1:1:android:evil" }))); r = await verifyAppCheck(tampered.join("."), env, deps()); ok("rejected: payload altered after signing", !r.ok && r.reason === "bad_signature");
fetches = 0; r = await verifyAppCheck(await sign(B, { alg: "RS256", kid: "kidB" }, claims()), env, deps()); ok("unknown kid -> one refetch, still unknown -> rejected", !r.ok && r.reason === "unknown_kid", JSON.stringify(r));
const before = fetches; for (let i = 0; i < 5; i++) await verifyAppCheck(await sign(B, { alg: "RS256", kid: "kidB" }, claims()), env, deps()); ok("a flood of unknown kids cannot cause a refetch storm", fetches === before, `fetches ${before} -> ${fetches}`);
jwks = [await jwkOf(A, "kidA"), await jwkOf(B, "kidB")]; const later = { now: () => NOW + 120000, fetch: fetchJwks };
r = await verifyAppCheck(await sign(B, { alg: "RS256", kid: "kidB" }, claims({ exp: t + 4000 })), env, later); ok("key rotation: a new kid is picked up after the cool-down", r.ok, JSON.stringify(r));
r = await verifyAppCheck(await sign(A, { alg: "RS256", kid: "kidA" }, claims()), { ...env, APPCHECK_APP_IDS: "1:other:android:zzz" }, deps()); ok("rejected: app id not on the allow-list", !r.ok && r.reason === "app_not_allowed");
r = await verifyAppCheck(good, { ...env, APPCHECK_APP_IDS: `x, ${APP}` }, deps()); ok("accepted: app id on the allow-list", r.ok);
r = await verifyAppCheck(good, {}, deps()); ok("project number missing -> not_configured (never accepts)", !r.ok && r.reason === "not_configured");
_resetAppCheckCache(); r = await verifyAppCheck(good, env, { now: () => NOW, fetch: async () => ({ ok: false, status: 500 }) }); ok("key server down + cold cache -> jwks_unavailable", !r.ok && r.reason === "jwks_unavailable");

// ---- rollout modes
const down = { now: () => NOW, fetch: async () => ({ ok: false, status: 500 }) };
_resetAppCheckCache(); jwks = [await jwkOf(A, "kidA")];
let g = await appCheckGate({ ...env }, undefined, deps()); ok("mode off (default): everything passes, nothing is checked", g.allow && Object.keys(g.counters).length === 0);
g = await appCheckGate({ ...env, APPCHECK_MODE: "monitor" }, undefined, deps()); ok("monitor: missing token passes but is counted", g.allow && g.counters.appcheck_missing === 1);
g = await appCheckGate({ ...env, APPCHECK_MODE: "monitor" }, "junk", deps()); ok("monitor: invalid token passes but is counted with its reason", g.allow && g.counters.appcheck_invalid === 1 && g.counters.appcheck_malformed === 1);
g = await appCheckGate({ ...env, APPCHECK_MODE: "monitor" }, good, deps()); ok("monitor: valid token counted ok", g.allow && g.counters.appcheck_ok === 1);
g = await appCheckGate({ ...env, APPCHECK_MODE: "enforce" }, undefined, deps()); ok("enforce: missing token -> 401 app_check", !g.allow && g.status === 401 && g.body.error === "app_check");
g = await appCheckGate({ ...env, APPCHECK_MODE: "enforce" }, "junk", deps()); ok("enforce: invalid token -> 401", !g.allow && g.status === 401);
g = await appCheckGate({ ...env, APPCHECK_MODE: "enforce" }, good, deps()); ok("enforce: valid token passes", g.allow);
_resetAppCheckCache(); g = await appCheckGate({ ...env, APPCHECK_MODE: "enforce" }, good, down); ok("enforce: key server down on a cold cache fails CLOSED (503, retryable)", !g.allow && g.status === 503 && g.body.error === "app_check_unavailable");
_resetAppCheckCache(); g = await appCheckGate({ ...env, APPCHECK_MODE: "monitor" }, good, down); ok("monitor: key server down never blocks users", g.allow);
g = await appCheckGate({ ...env, APPCHECK_MODE: "ENFORCE " }, undefined, deps()); ok("mode text is case- and whitespace-insensitive (\"ENFORCE \" enforces)", !g.allow);
g = await appCheckGate({ ...env, APPCHECK_MODE: "enfroce" }, undefined, deps()); ok("a typo in the mode never blocks and is not silently 'off': it runs as monitor and counts", g.allow && g.counters.appcheck_missing === 1);
ok("the typo is reported in the status warnings", statusReport({ ...env, APPCHECK_MODE: "enfroce" }).configWarnings.some((w) => /not recognised/.test(w)));
ok("empty / off / whitespace variants", appCheckMode({}) === "off" && appCheckMode({ APPCHECK_MODE: "" }) === "off" && appCheckMode({ APPCHECK_MODE: " OFF " }) === "off" && appCheckMode({ APPCHECK_MODE: " Enforce " }) === "enforce");
const st = JSON.stringify(statusReport({ ...env, APPCHECK_MODE: "monitor", APPCHECK_APP_IDS: APP }));
ok("status shows the mode, never the project number or app ids", /"mode":"monitor"/.test(st) && !st.includes(NUM) && !st.includes(APP));
console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
