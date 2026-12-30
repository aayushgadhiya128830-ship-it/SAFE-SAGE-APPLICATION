// ONE list of scenarios, replayed by (a) the model interpreter here and (b) Google's emulator in CI (backend/rules-tests).
// Payloads mirror exactly what the apps send (see tools/rules-model/extract_writes.py, which fails if the code drifts).
const ST = { $serverTimestamp: true };
const OLD = { $ts: "2020-01-01T00:00:00Z" };                           // a back-dated timestamp
export const A = {
  u1: { uid: "u1", email: "u1@x.com" }, u2: { uid: "u2", email: "u2@x.com" }, adm: { uid: "adm", email: "adm@x.com" },
  mod: { uid: "mod", email: "mod@x.com" }, bad: { uid: "bad", email: "bad@x.com" }, g1: { uid: "g1", email: "g@x.com" },
};
export const SEED = {
  "admins/adm": { role: "admin" }, "admins/mod": { role: "moderator" },
  "users/u1": { email: "u1@x.com" }, "users/u2": { email: "u2@x.com" }, "users/bad": { email: "bad@x.com", suspended: true },
  "users/g1": { email: "g@x.com" }, "users/adm": { email: "adm@x.com" },
};
const without = (o, ...ks) => Object.fromEntries(Object.entries(o).filter(([k]) => !ks.includes(k)));
const rep = (n, c = "a") => c.repeat(n);

export const scanDoc = (o = {}) => ({ uid: "u1", type: "text", preview: "Dear customer your KYC will expire", score: 72, level: "HIGH", category: "KYC fraud", source: "rules", persona: "Fake Bank Officer", saved: false, warnings: ["a", "b"], scanId: "ab12cd34", verdict: "SUSPICIOUS", confidence: "MEDIUM", status: "COMPLETE", engine: "SafeSage rules engine 2.0", startedAt: 1766138400000, finishedAt: 1766138400100, evidence: ["RULE: x"], createdAt: ST, ...o });
export const statDoc = (o = {}) => ({ type: "text", category: "KYC fraud", level: "HIGH", source: "rules", score: 72, verdict: "SUSPICIOUS", status: "COMPLETE", kind: "text", day: "2026-12-19", createdAt: ST, ...o });
export const reportDoc = (o = {}) => ({ uid: "u1", type: "url", value: "http://evil.example/login", note: "got this by SMS", status: "pending", createdAt: ST, ...o });
export const complaintDoc = (o = {}) => ({ uid: "u1", email: "u1@x.com", subject: "App problem", message: "The scan screen froze when I pasted a long message.", status: "open", createdAt: ST, ...o });
export const incidentDoc = (o = {}) => ({ uid: "u1", category: "UPI fraud", amount: 5000, contact: "9XXXXXXXX1", details: "paid on a fake QR", status: "open", createdAt: ST, ...o });
export const linkDoc = (o = {}) => ({ ownerUid: "u1", ownerEmail: "u1@x.com", guardianEmail: "g@x.com", status: "pending", createdAt: ST, ...o });
export const alertDoc = (o = {}) => ({ ownerUid: "u1", ownerEmail: "u1@x.com", category: "SOS", guardianUids: ["g1"], ackBy: [], createdAt: ST, ...o });
export const patternDoc = (o = {}) => ({ type: "url", value: "evil-bank.top", category: "Phishing", severity: 60, active: true, createdBy: "adm", createdAt: ST, ...o });
export const config = (o = {}) => ({ maintenance: false, aiEnabled: true, coachEnabled: true, radarEnabled: true, familyEnabled: true, maintenanceMessage: "SafeSage is under maintenance.", thresholdMedium: 30, thresholdHigh: 60, thresholdCritical: 80, aiProxyUrls: ["https://api.example.com"], ...o });

export const scenarios = [];
const S = (name, expect, spec) => scenarios.push({ name, expect, seed: {}, ...spec });

// ---------------------------------------------------------------- admins
S("admins: a user can read their own (non-existent) admin doc", true, { auth: A.u1, op: "get", path: "admins/u1" });
S("admins: a user cannot read another staff doc", false, { auth: A.u1, op: "get", path: "admins/adm" });
S("admins: admin can list staff", true, { auth: A.adm, op: "list", path: "admins/x", seed: SEED });
S("admins: moderator cannot list staff", false, { auth: A.mod, op: "list", path: "admins/x", seed: SEED });
S("admins: nobody can write (not even an admin)", false, { auth: A.adm, op: "create", path: "admins/u1", data: { role: "admin" }, seed: SEED });
S("admins: a user cannot make themselves admin", false, { auth: A.u1, op: "create", path: "admins/u1", data: { role: "admin" } });

// ---------------------------------------------------------------- users
S("users: touch() on a brand-new profile", true, { auth: { uid: "n1", email: "n1@x.com" }, op: "set_merge", path: "users/n1", data: { email: "n1@x.com", lastSeen: ST } });
S("users: registration creates email + displayName + createdAt + lastSeen", true, { auth: { uid: "n1", email: "N1@x.com" }, op: "set_merge", path: "users/n1", data: { email: "N1@x.com", displayName: "Asha", createdAt: ST, lastSeen: ST } });
S("users: cannot create a profile for someone else", false, { auth: A.u1, op: "create", path: "users/u2x", data: { email: "u1@x.com" } });
S("users: cannot create with a role field", false, { auth: { uid: "n1", email: "n1@x.com" }, op: "create", path: "users/n1", data: { email: "n1@x.com", role: "admin" } });
S("users: cannot create already suspended-flagged (bypass)", false, { auth: { uid: "n1", email: "n1@x.com" }, op: "create", path: "users/n1", data: { email: "n1@x.com", suspended: false } });
S("users: cannot register someone else's email", false, { auth: { uid: "n1", email: "n1@x.com" }, op: "create", path: "users/n1", data: { email: "ceo@bank.com" } });
S("users: touch() on an existing profile", true, { auth: A.u1, op: "set_merge", path: "users/u1", data: { email: "u1@x.com", lastSeen: ST }, seed: SEED });
S("users: edit own name", true, { auth: A.u1, op: "set_merge", path: "users/u1", data: { displayName: "Asha K" }, seed: SEED });
S("users: name longer than 60 is refused", false, { auth: A.u1, op: "set_merge", path: "users/u1", data: { displayName: rep(61) }, seed: SEED });
S("users: back-dated lastSeen is refused", false, { auth: A.u1, op: "set_merge", path: "users/u1", data: { lastSeen: OLD }, seed: SEED });
S("users: a user cannot un-suspend themselves", false, { auth: A.bad, op: "update", path: "users/bad", patch: { suspended: false }, seed: SEED });
S("users: a user cannot grant themselves a role", false, { auth: A.u1, op: "update", path: "users/u1", patch: { role: "admin" }, seed: SEED });
S("users: admin can suspend", true, { auth: A.adm, op: "update", path: "users/u1", patch: { suspended: true }, seed: SEED });
S("users: admin can restore", true, { auth: A.adm, op: "update", path: "users/bad", patch: { suspended: false }, seed: SEED });
S("users: admin cannot rewrite a user's email", false, { auth: A.adm, op: "update", path: "users/u1", patch: { email: "x@y.com" }, seed: SEED });
S("users: moderator cannot suspend", false, { auth: A.mod, op: "update", path: "users/u1", patch: { suspended: true }, seed: SEED });
S("users: suspended flag must be a boolean", false, { auth: A.adm, op: "update", path: "users/u1", patch: { suspended: "yes" }, seed: SEED });
S("users: owner can read own profile", true, { auth: A.u1, op: "get", path: "users/u1", seed: SEED });
S("users: another user cannot read it", false, { auth: A.u2, op: "get", path: "users/u1", seed: SEED });
S("users: moderator can read a profile (support)", true, { auth: A.mod, op: "get", path: "users/u1", seed: SEED });
S("users: admin can list users", true, { auth: A.adm, op: "list", path: "users/x", seed: SEED });
S("users: moderator cannot list all users", false, { auth: A.mod, op: "list", path: "users/x", seed: SEED });
S("users: a user cannot list users", false, { auth: A.u1, op: "list", path: "users/x", seed: SEED });
S("users: owner can delete own profile (account deletion)", true, { auth: A.u1, op: "delete", path: "users/u1", seed: SEED });
S("users: another user cannot delete it", false, { auth: A.u2, op: "delete", path: "users/u1", seed: SEED });

// ---------------------------------------------------------------- scanResults
S("scanResults: a normal scan is saved", true, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc(), seed: SEED });
S("scanResults: a v1-era client (fewer fields) still works", true, { auth: A.u1, op: "create", path: "scanResults/s1", data: without(scanDoc(), "scanId", "verdict", "confidence", "status", "engine", "startedAt", "finishedAt", "evidence"), seed: SEED });
S("scanResults: extra unknown field refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ secret: "x" }), seed: SEED });
S("scanResults: cannot save a scan for another uid", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ uid: "u2" }), seed: SEED });
S("scanResults: score above 100 refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ score: 101 }), seed: SEED });
S("scanResults: score must be an integer", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ score: "72" }), seed: SEED });
S("scanResults: unknown level refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ level: "SAFE" }), seed: SEED });
S("scanResults: preview over 100 chars refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ preview: rep(101) }), seed: SEED });
S("scanResults: 6 warnings refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ warnings: ["1", "2", "3", "4", "5", "6"] }), seed: SEED });
S("scanResults: a new scan cannot start bookmarked", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ saved: true }), seed: SEED });
S("scanResults: back-dated scan refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ createdAt: OLD }), seed: SEED });
S("scanResults: anonymous cannot save", false, { auth: null, op: "create", path: "scanResults/s1", data: scanDoc(), seed: SEED });
const SCAN_SEED = { ...SEED, "scanResults/s1": { uid: "u1", saved: false, score: 72, level: "HIGH" } };
S("scanResults: owner reads own scan", true, { auth: A.u1, op: "get", path: "scanResults/s1", seed: SCAN_SEED });
S("scanResults: other users cannot read it", false, { auth: A.u2, op: "get", path: "scanResults/s1", seed: SCAN_SEED });
S("scanResults: not even an admin can read private history", false, { auth: A.adm, op: "get", path: "scanResults/s1", seed: SCAN_SEED });
S("scanResults: owner can bookmark", true, { auth: A.u1, op: "update", path: "scanResults/s1", patch: { saved: true }, seed: SCAN_SEED });
S("scanResults: owner cannot tamper with the score", false, { auth: A.u1, op: "update", path: "scanResults/s1", patch: { score: 0 }, seed: SCAN_SEED });
S("scanResults: another user cannot bookmark it", false, { auth: A.u2, op: "update", path: "scanResults/s1", patch: { saved: true }, seed: SCAN_SEED });
S("scanResults: owner can delete", true, { auth: A.u1, op: "delete", path: "scanResults/s1", seed: SCAN_SEED });
S("scanResults: another user cannot delete", false, { auth: A.u2, op: "delete", path: "scanResults/s1", seed: SCAN_SEED });

// ---------------------------------------------------------------- scanStats / aiEvents (anonymous telemetry)
S("scanStats: a normal anonymous event", true, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc() });
S("scanStats: an event cannot carry a uid", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ uid: "u1" }) });
S("scanStats: no free-text field is accepted", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ content: "my private message" }) });
S("scanStats: score must be an integer", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ score: "x" }) });
S("scanStats: malformed day refused", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ day: "yesterday" }) });
S("scanStats: unknown level refused", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ level: "X" }) });
S("scanStats: back-dated event refused", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ createdAt: OLD }) });
S("scanStats: anonymous (not signed in) refused", false, { auth: null, op: "create", path: "scanStats/e1", data: statDoc() });
S("scanStats: admin can read", true, { auth: A.adm, op: "get", path: "scanStats/e1", seed: { ...SEED, "scanStats/e1": statDoc({ createdAt: OLD }) } });
S("scanStats: a user cannot read the analytics", false, { auth: A.u1, op: "get", path: "scanStats/e1", seed: { ...SEED, "scanStats/e1": statDoc({ createdAt: OLD }) } });
S("aiEvents: success event", true, { auth: A.u1, op: "create", path: "aiEvents/e1", data: { ok: true, error: "", createdAt: ST } });
S("aiEvents: failure carries only a short code", true, { auth: A.u1, op: "create", path: "aiEvents/e1", data: { ok: false, error: "billing", createdAt: ST } });
S("aiEvents: error text over 60 chars refused", false, { auth: A.u1, op: "create", path: "aiEvents/e1", data: { ok: false, error: rep(61), createdAt: ST } });
S("aiEvents: extra field refused", false, { auth: A.u1, op: "create", path: "aiEvents/e1", data: { ok: true, error: "", createdAt: ST, content: "x" } });
S("aiEvents: ok must be boolean", false, { auth: A.u1, op: "create", path: "aiEvents/e1", data: { ok: "yes", error: "", createdAt: ST } });
S("aiEvents: admin can read", true, { auth: A.adm, op: "get", path: "aiEvents/e1", seed: { ...SEED, "aiEvents/e1": { ok: true, error: "" } } });
S("aiEvents: a user cannot read", false, { auth: A.u1, op: "get", path: "aiEvents/e1", seed: { ...SEED, "aiEvents/e1": { ok: true, error: "" } } });

// ---------------------------------------------------------------- scamPatterns (admin-published threat list)
S("scamPatterns: signed-in user can read (sync)", true, { auth: A.u1, op: "get", path: "scamPatterns/p1", seed: { ...SEED, "scamPatterns/p1": patternDoc({ createdAt: OLD }) } });
S("scamPatterns: anonymous cannot read", false, { auth: null, op: "get", path: "scamPatterns/p1", seed: { ...SEED, "scamPatterns/p1": patternDoc({ createdAt: OLD }) } });
S("scamPatterns: admin adds a pattern", true, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc(), seed: SEED });
S("scamPatterns: moderator cannot add", false, { auth: A.mod, op: "create", path: "scamPatterns/p2", data: patternDoc({ createdBy: "mod" }), seed: SEED });
S("scamPatterns: user cannot add", false, { auth: A.u1, op: "create", path: "scamPatterns/p2", data: patternDoc({ createdBy: "u1" }), seed: SEED });
S("scamPatterns: severity above 100 refused", false, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc({ severity: 500 }), seed: SEED });
S("scamPatterns: createdBy must be the author", false, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc({ createdBy: "someone" }), seed: SEED });
S("scamPatterns: admin can deactivate", true, { auth: A.adm, op: "update", path: "scamPatterns/p1", patch: { active: false }, seed: { ...SEED, "scamPatterns/p1": patternDoc({ createdAt: OLD }) } });
S("scamPatterns: moderator cannot deactivate", false, { auth: A.mod, op: "update", path: "scamPatterns/p1", patch: { active: false }, seed: { ...SEED, "scamPatterns/p1": patternDoc({ createdAt: OLD }) } });
S("scamPatterns: admin can delete", true, { auth: A.adm, op: "delete", path: "scamPatterns/p1", seed: { ...SEED, "scamPatterns/p1": patternDoc({ createdAt: OLD }) } });

// ---------------------------------------------------------------- communityReports
S("reports: a normal report", true, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc(), seed: SEED });
S("reports: report without a note", true, { auth: A.u1, op: "create", path: "communityReports/r1", data: without(reportDoc(), "note"), seed: SEED });
S("reports: a SUSPENDED user cannot report (server-side enforcement)", false, { auth: A.bad, op: "create", path: "communityReports/r1", data: reportDoc({ uid: "bad" }), seed: SEED });
S("reports: a user with no profile yet can still report", true, { auth: { uid: "n9", email: "n9@x.com" }, op: "create", path: "communityReports/r1", data: reportDoc({ uid: "n9" }), seed: SEED });
S("reports: cannot report as someone else", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ uid: "u2" }), seed: SEED });
S("reports: cannot self-verify", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ status: "verified" }), seed: SEED });
S("reports: unknown type refused", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ type: "exe" }), seed: SEED });
S("reports: value over 300 refused", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ value: rep(301) }), seed: SEED });
S("reports: empty value refused", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ value: "" }), seed: SEED });
S("reports: note over 300 refused", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ note: rep(301) }), seed: SEED });
S("reports: extra field refused", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ reviewedBy: "adm" }), seed: SEED });
S("reports: back-dated refused", false, { auth: A.u1, op: "create", path: "communityReports/r1", data: reportDoc({ createdAt: OLD }), seed: SEED });
const REP_SEED = { ...SEED, "communityReports/r1": reportDoc({ createdAt: OLD }), "communityReports/r2": reportDoc({ uid: "u2", status: "verified", createdAt: OLD }), "communityReports/r3": reportDoc({ uid: "u2", createdAt: OLD }) };
S("reports: owner reads own pending report", true, { auth: A.u1, op: "get", path: "communityReports/r1", seed: REP_SEED });
S("reports: everyone reads VERIFIED reports (Radar)", true, { auth: A.u1, op: "get", path: "communityReports/r2", seed: REP_SEED });
S("reports: others' PENDING reports are private", false, { auth: A.u1, op: "get", path: "communityReports/r3", seed: REP_SEED });
S("reports: staff read any", true, { auth: A.mod, op: "get", path: "communityReports/r3", seed: REP_SEED });
S("reports: owner cannot edit own report", false, { auth: A.u1, op: "update", path: "communityReports/r1", patch: { value: "other" }, seed: REP_SEED });
S("reports: owner cannot verify own report", false, { auth: A.u1, op: "update", path: "communityReports/r1", patch: { status: "verified" }, seed: REP_SEED });
S("reports: moderator can verify (status + reviewer fields)", true, { auth: A.mod, op: "update", path: "communityReports/r1", patch: { status: "verified", reviewedBy: "mod", reviewedAt: ST }, seed: REP_SEED });
S("reports: moderator can reject", true, { auth: A.mod, op: "update", path: "communityReports/r1", patch: { status: "rejected", reviewedBy: "mod", reviewedAt: ST }, seed: REP_SEED });
S("reports: moderator cannot rewrite the reported value", false, { auth: A.mod, op: "update", path: "communityReports/r1", patch: { value: "http://good.example" }, seed: REP_SEED });
S("reports: moderator cannot set an arbitrary status", false, { auth: A.mod, op: "update", path: "communityReports/r1", patch: { status: "banana" }, seed: REP_SEED });
S("reports: staff can delete", true, { auth: A.mod, op: "delete", path: "communityReports/r1", seed: REP_SEED });
S("reports: user cannot delete", false, { auth: A.u1, op: "delete", path: "communityReports/r1", seed: REP_SEED });

// ---------------------------------------------------------------- complaints
S("complaints: a normal complaint", true, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc(), seed: SEED });
S("complaints: email in a different case is accepted", true, { auth: { uid: "u1", email: "u1@x.com" }, op: "create", path: "complaints/c1", data: complaintDoc({ email: "U1@X.com" }), seed: SEED });
S("complaints: a suspended user cannot file", false, { auth: A.bad, op: "create", path: "complaints/c1", data: complaintDoc({ uid: "bad", email: "bad@x.com" }), seed: SEED });
S("complaints: cannot use another person's email", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ email: "boss@x.com" }), seed: SEED });
S("complaints: cannot file as another uid", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ uid: "u2" }), seed: SEED });
S("complaints: subject over 100 refused", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ subject: rep(101) }), seed: SEED });
S("complaints: message over 800 refused", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ message: rep(801) }), seed: SEED });
S("complaints: cannot be created already resolved", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ status: "resolved" }), seed: SEED });
const CMP_SEED = { ...SEED, "complaints/c1": complaintDoc({ createdAt: OLD }) };
S("complaints: staff can read", true, { auth: A.mod, op: "get", path: "complaints/c1", seed: CMP_SEED });
S("complaints: owner can read", true, { auth: A.u1, op: "get", path: "complaints/c1", seed: CMP_SEED });
S("complaints: another user cannot read", false, { auth: A.u2, op: "get", path: "complaints/c1", seed: CMP_SEED });
S("complaints: staff can resolve", true, { auth: A.mod, op: "update", path: "complaints/c1", patch: { status: "resolved", reviewedBy: "mod", reviewedAt: ST }, seed: CMP_SEED });
S("complaints: staff cannot edit the message", false, { auth: A.mod, op: "update", path: "complaints/c1", patch: { message: "changed" }, seed: CMP_SEED });
S("complaints: owner cannot edit", false, { auth: A.u1, op: "update", path: "complaints/c1", patch: { message: "changed" }, seed: CMP_SEED });
S("complaints: owner can delete", true, { auth: A.u1, op: "delete", path: "complaints/c1", seed: CMP_SEED });
S("complaints: admin can delete", true, { auth: A.adm, op: "delete", path: "complaints/c1", seed: CMP_SEED });
S("complaints: moderator cannot delete", false, { auth: A.mod, op: "delete", path: "complaints/c1", seed: CMP_SEED });

// ---------------------------------------------------------------- incidents
S("incidents: a normal incident", true, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc(), seed: SEED });
S("incidents: negative amount refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ amount: -5 }), seed: SEED });
S("incidents: fractional amount refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ amount: 10.5 }), seed: SEED });
S("incidents: details over 500 refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ details: rep(501) }), seed: SEED });
S("incidents: extra field refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ x: 1 }), seed: SEED });
S("incidents: cannot start as closed", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ status: "closed" }), seed: SEED });
const INC_SEED = { ...SEED, "incidents/i1": incidentDoc({ createdAt: OLD }) };
S("incidents: owner reads", true, { auth: A.u1, op: "get", path: "incidents/i1", seed: INC_SEED });
S("incidents: staff cannot read private incidents", false, { auth: A.adm, op: "get", path: "incidents/i1", seed: INC_SEED });
S("incidents: owner can mark resolved", true, { auth: A.u1, op: "update", path: "incidents/i1", patch: { status: "resolved" }, seed: INC_SEED });
S("incidents: owner cannot rewrite the details later", false, { auth: A.u1, op: "update", path: "incidents/i1", patch: { details: "edited" }, seed: INC_SEED });
S("incidents: owner can delete", true, { auth: A.u1, op: "delete", path: "incidents/i1", seed: INC_SEED });

// ---------------------------------------------------------------- quizResults / userStatistics
S("quiz: a normal result (3 of 5)", true, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: 3, total: 5, xp: 30, createdAt: ST } });
S("quiz: xp must equal correct x 10", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: 3, total: 5, xp: 999, createdAt: ST } });
S("quiz: correct cannot exceed total", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: 6, total: 5, xp: 60, createdAt: ST } });
S("quiz: absurd quiz length refused", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: 21, total: 21, xp: 210, createdAt: ST } });
S("quiz: cannot record for another uid", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u2", correct: 3, total: 5, xp: 30, createdAt: ST } });
S("quiz: owner reads own", true, { auth: A.u1, op: "get", path: "quizResults/q1", seed: { ...SEED, "quizResults/q1": { uid: "u1", correct: 3, total: 5, xp: 30 } } });
S("quiz: others cannot", false, { auth: A.u2, op: "get", path: "quizResults/q1", seed: { ...SEED, "quizResults/q1": { uid: "u1", correct: 3, total: 5, xp: 30 } } });
const STAT_SEED = { ...SEED, "userStatistics/u1": { xp: 30, quizzes: 1, streak: 1, lastDay: "2026-12-18" } };
S("xp: first quiz creates the stats document", true, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 30 }, quizzes: { $inc: 1 }, streak: 1, lastDay: "2026-12-19" }, seed: SEED });
S("xp: first write cannot claim a huge XP", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: 999999, quizzes: 1, streak: 1, lastDay: "2026-12-19" }, seed: SEED });
S("xp: first write cannot claim 101", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: 101, quizzes: 1, streak: 1, lastDay: "2026-12-19" }, seed: SEED });
S("xp: first write cannot start with 2 quizzes", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: 20, quizzes: 2, streak: 1, lastDay: "2026-12-19" }, seed: SEED });
S("xp: next-day quiz extends the streak", true, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 50 }, quizzes: { $inc: 1 }, streak: 2, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("xp: same-day quiz keeps the streak", true, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 20 }, quizzes: { $inc: 1 }, streak: 1, lastDay: "2026-12-18" }, seed: STAT_SEED });
S("xp: a forged jump of +5000 is refused", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 5000 }, quizzes: { $inc: 1 }, streak: 1, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("xp: XP cannot go down", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: -10 }, quizzes: { $inc: 1 }, streak: 1, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("xp: two quizzes counted in one write refused", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 10 }, quizzes: { $inc: 2 }, streak: 1, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("xp: streak cannot jump to 50", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 10 }, quizzes: { $inc: 1 }, streak: 50, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("xp: cannot add a badge field", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 10 }, quizzes: { $inc: 1 }, streak: 1, lastDay: "2026-12-19", badge: "Guardian" }, seed: STAT_SEED });
S("xp: cannot write someone else's stats", false, { auth: A.u2, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 10 }, quizzes: { $inc: 1 }, streak: 1, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("xp: owner reads own stats", true, { auth: A.u1, op: "get", path: "userStatistics/u1", seed: STAT_SEED });
S("xp: others cannot read", false, { auth: A.u2, op: "get", path: "userStatistics/u1", seed: STAT_SEED });
S("xp: owner can delete (account deletion)", true, { auth: A.u1, op: "delete", path: "userStatistics/u1", seed: STAT_SEED });

// ---------------------------------------------------------------- familyLinks / emergencyAlerts
S("family: invite a guardian", true, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc(), seed: SEED });
S("family: a suspended user cannot invite", false, { auth: A.bad, op: "create", path: "familyLinks/l1", data: linkDoc({ ownerUid: "bad", ownerEmail: "bad@x.com" }), seed: SEED });
S("family: cannot invite yourself", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ guardianEmail: "u1@x.com" }), seed: SEED });
S("family: cannot forge the owner e-mail", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ ownerEmail: "ceo@bank.com" }), seed: SEED });
S("family: cannot create an already-accepted link", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ status: "accepted" }), seed: SEED });
S("family: cannot pre-fill a guardianUid", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ guardianUid: "g1" }), seed: SEED });
S("family: cannot invite as another owner", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ ownerUid: "u2" }), seed: SEED });
const LINK_SEED = { ...SEED, "familyLinks/l1": linkDoc({ createdAt: OLD }), "familyLinks/l2": linkDoc({ createdAt: OLD, status: "accepted", guardianUid: "g1" }) };
S("family: the invited guardian accepts", true, { auth: A.g1, op: "update", path: "familyLinks/l1", patch: { status: "accepted", guardianUid: "g1" }, seed: LINK_SEED });
S("family: accepting with another uid is refused", false, { auth: A.g1, op: "update", path: "familyLinks/l1", patch: { status: "accepted", guardianUid: "u2" }, seed: LINK_SEED });
S("family: someone else cannot accept", false, { auth: A.u2, op: "update", path: "familyLinks/l1", patch: { status: "accepted", guardianUid: "u2" }, seed: LINK_SEED });
S("family: the owner cannot accept their own invite", false, { auth: A.u1, op: "update", path: "familyLinks/l1", patch: { status: "accepted", guardianUid: "u1" }, seed: LINK_SEED });
S("family: the guardian cannot change the e-mail", false, { auth: A.g1, op: "update", path: "familyLinks/l1", patch: { guardianEmail: "evil@x.com" }, seed: LINK_SEED });
S("family: owner reads", true, { auth: A.u1, op: "get", path: "familyLinks/l1", seed: LINK_SEED });
S("family: guardian reads", true, { auth: A.g1, op: "get", path: "familyLinks/l1", seed: LINK_SEED });
S("family: a stranger cannot read", false, { auth: A.u2, op: "get", path: "familyLinks/l1", seed: LINK_SEED });
S("family: owner can remove a guardian", true, { auth: A.u1, op: "delete", path: "familyLinks/l1", seed: LINK_SEED });
S("family: guardian can leave", true, { auth: A.g1, op: "delete", path: "familyLinks/l1", seed: LINK_SEED });
S("family: a stranger cannot delete", false, { auth: A.u2, op: "delete", path: "familyLinks/l1", seed: LINK_SEED });
S("alert: SOS to an accepted guardian", true, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc(), seed: SEED });
S("alert: a suspended user cannot send", false, { auth: A.bad, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ ownerUid: "bad", ownerEmail: "bad@x.com" }), seed: SEED });
S("alert: with no guardians is refused", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ guardianUids: [] }), seed: SEED });
S("alert: 9 guardians refused", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ guardianUids: ["1", "2", "3", "4", "5", "6", "7", "8", "9"] }), seed: SEED });
S("alert: cannot list yourself as your own guardian", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ guardianUids: ["u1"] }), seed: SEED });
S("alert: cannot forge the owner e-mail", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ ownerEmail: "x@y.com" }), seed: SEED });
S("alert: cannot be created pre-acknowledged", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ ackBy: ["g1"] }), seed: SEED });
S("alert: extra field refused", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ link: "http://evil.example" }), seed: SEED });
const AL_SEED = { ...SEED, "emergencyAlerts/a1": alertDoc({ createdAt: OLD, guardianUids: ["g1", "g2"], ackBy: ["g2"] }) };
S("alert: guardian acknowledges", true, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["g1"] } }, seed: AL_SEED });
S("alert: acknowledging twice is harmless", true, { auth: { uid: "g2", email: "g2@x.com" }, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["g2"] } }, seed: AL_SEED });
S("alert: a guardian cannot erase another's acknowledgement", false, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: ["g1"] }, seed: AL_SEED });
S("alert: a guardian cannot acknowledge as someone else", false, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["g2", "u9"] } }, seed: { ...AL_SEED, "emergencyAlerts/a1": alertDoc({ createdAt: OLD, guardianUids: ["g1", "g2"], ackBy: [] }) } });
S("alert: a non-guardian cannot acknowledge", false, { auth: A.u2, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["u2"] } }, seed: AL_SEED });
S("alert: the owner cannot acknowledge their own alert", false, { auth: A.u1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["u1"] } }, seed: AL_SEED });
S("alert: a guardian cannot change the category", false, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { category: "x" }, seed: AL_SEED });
S("alert: owner reads", true, { auth: A.u1, op: "get", path: "emergencyAlerts/a1", seed: AL_SEED });
S("alert: guardian reads", true, { auth: A.g1, op: "get", path: "emergencyAlerts/a1", seed: AL_SEED });
S("alert: a stranger cannot read", false, { auth: A.u2, op: "get", path: "emergencyAlerts/a1", seed: AL_SEED });
S("alert: owner can delete", true, { auth: A.u1, op: "delete", path: "emergencyAlerts/a1", seed: AL_SEED });
S("alert: a guardian cannot delete", false, { auth: A.g1, op: "delete", path: "emergencyAlerts/a1", seed: AL_SEED });

// ---------------------------------------------------------------- notifications / config / audit
const NOTE = { title: "Beware of KYC SMS", body: "Banks never ask for OTP.", severity: "warning", createdBy: "adm", createdAt: ST };
S("notices: signed-in user reads", true, { auth: A.u1, op: "get", path: "notifications/n1", seed: { ...SEED, "notifications/n1": { ...NOTE, createdAt: OLD } } });
S("notices: anonymous cannot read", false, { auth: null, op: "get", path: "notifications/n1", seed: { ...SEED, "notifications/n1": { ...NOTE, createdAt: OLD } } });
S("notices: admin publishes", true, { auth: A.adm, op: "create", path: "notifications/n2", data: NOTE, seed: SEED });
S("notices: moderator cannot publish", false, { auth: A.mod, op: "create", path: "notifications/n2", data: { ...NOTE, createdBy: "mod" }, seed: SEED });
S("notices: user cannot publish", false, { auth: A.u1, op: "create", path: "notifications/n2", data: { ...NOTE, createdBy: "u1" }, seed: SEED });
S("notices: createdBy cannot be forged", false, { auth: A.adm, op: "create", path: "notifications/n2", data: { ...NOTE, createdBy: "someone" }, seed: SEED });
S("notices: oversize title refused", false, { auth: A.adm, op: "create", path: "notifications/n2", data: { ...NOTE, title: rep(101) }, seed: SEED });
S("notices: admin can delete", true, { auth: A.adm, op: "delete", path: "notifications/n1", seed: { ...SEED, "notifications/n1": { ...NOTE, createdAt: OLD } } });
S("notices: user cannot delete", false, { auth: A.u1, op: "delete", path: "notifications/n1", seed: { ...SEED, "notifications/n1": { ...NOTE, createdAt: OLD } } });
S("config: any signed-in user reads", true, { auth: A.u1, op: "get", path: "appConfiguration/config", seed: { ...SEED, "appConfiguration/config": config() } });
S("config: anonymous cannot read", false, { auth: null, op: "get", path: "appConfiguration/config", seed: { ...SEED, "appConfiguration/config": config() } });
S("config: admin saves the full screen", true, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config(), seed: SEED });
S("config: admin saves without backend URLs", true, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: without(config(), "aiProxyUrls"), seed: SEED });
S("config: a user cannot write", false, { auth: A.u1, op: "set_merge", path: "appConfiguration/config", data: config(), seed: SEED });
S("config: a moderator cannot write", false, { auth: A.mod, op: "set_merge", path: "appConfiguration/config", data: config(), seed: SEED });
S("config: an http URL is refused", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ aiProxyUrls: ["http://a.example.com"] }), seed: SEED });
S("config: a URL with a space/query trick is refused", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ aiProxyUrls: ["https://a.example.com x"] }), seed: SEED });
S("config: more than 3 URLs refused", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ aiProxyUrls: ["https://a.example.com", "https://b.example.com", "https://c.example.com", "https://d.example.com"] }), seed: SEED });
S("config: URLs must be a list", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ aiProxyUrls: "https://a.example.com" }), seed: SEED });
S("config: thresholds must be ascending", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ thresholdMedium: 70, thresholdHigh: 60 }), seed: SEED });
S("config: threshold 0 refused", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ thresholdMedium: 0 }), seed: SEED });
S("config: maintenance message over 300 refused", false, { auth: A.adm, op: "set_merge", path: "appConfiguration/config", data: config({ maintenanceMessage: rep(301) }), seed: SEED });
const AUD = { uid: "adm", email: "adm@x.com", action: "config_update", target: "ai=true", createdAt: ST };
S("audit: staff append an entry", true, { auth: A.adm, op: "create", path: "adminAuditLogs/l1", data: AUD, seed: SEED });
S("audit: moderators append too", true, { auth: A.mod, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, uid: "mod", email: "mod@x.com" }, seed: SEED });
S("audit: a user cannot", false, { auth: A.u1, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, uid: "u1" }, seed: SEED });
S("audit: cannot log as another staff member", false, { auth: A.mod, op: "create", path: "adminAuditLogs/l1", data: AUD, seed: SEED });
S("audit: extra field refused", false, { auth: A.adm, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, note: "x" }, seed: SEED });
S("audit: back-dated entry refused", false, { auth: A.adm, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, createdAt: OLD }, seed: SEED });
S("audit: admin reads", true, { auth: A.adm, op: "get", path: "adminAuditLogs/l1", seed: { ...SEED, "adminAuditLogs/l1": { ...AUD, createdAt: OLD } } });
S("audit: moderator cannot read the trail", false, { auth: A.mod, op: "get", path: "adminAuditLogs/l1", seed: { ...SEED, "adminAuditLogs/l1": { ...AUD, createdAt: OLD } } });
S("audit: entries are immutable (admin cannot edit)", false, { auth: A.adm, op: "update", path: "adminAuditLogs/l1", patch: { action: "nothing" }, seed: { ...SEED, "adminAuditLogs/l1": { ...AUD, createdAt: OLD } } });
S("audit: entries cannot be deleted", false, { auth: A.adm, op: "delete", path: "adminAuditLogs/l1", seed: { ...SEED, "adminAuditLogs/l1": { ...AUD, createdAt: OLD } } });

// ---------------------------------------------------------------- default deny
S("default: an unknown collection is closed to everyone, even admins (read)", false, { auth: A.adm, op: "get", path: "secrets/s1", seed: SEED });
S("default: an unknown collection is closed to everyone, even admins (write)", false, { auth: A.adm, op: "create", path: "secrets/s1", data: { a: 1 }, seed: SEED });
S("default: a nested unknown path is closed", false, { auth: A.u1, op: "create", path: "users/u1/private/x", data: { a: 1 }, seed: SEED });

// ================================================================ round 2: scenarios added after mutation testing found blind spots
const N1 = { uid: "n1", email: "n1@x.com" };
S("admins: a moderator cannot read another staff member's doc", false, { auth: A.mod, op: "get", path: "admins/adm", seed: SEED });
S("users: create with an over-long e-mail refused", false, { auth: N1, op: "create", path: "users/n1", data: { email: rep(250) + "@x.com" } });
S("users: create with an over-long name refused", false, { auth: N1, op: "create", path: "users/n1", data: { email: "n1@x.com", displayName: rep(61) } });
S("users: create with a back-dated createdAt refused", false, { auth: N1, op: "create", path: "users/n1", data: { email: "n1@x.com", createdAt: OLD } });
S("users: create with a back-dated lastSeen refused", false, { auth: N1, op: "create", path: "users/n1", data: { email: "n1@x.com", lastSeen: OLD } });
S("users: update to someone else's e-mail refused", false, { auth: A.u1, op: "update", path: "users/u1", patch: { email: "ceo@bank.com" }, seed: SEED });
S("users: update with an over-long e-mail refused", false, { auth: A.u1, op: "update", path: "users/u1", patch: { email: rep(250) + "@x.com" }, seed: SEED });
S("scanResults: type over 20 chars refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ type: rep(21) }), seed: SEED });
S("scanResults: category over 80 chars refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ category: rep(81) }), seed: SEED });
S("scanResults: persona over 80 chars refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ persona: rep(81) }), seed: SEED });
S("scanResults: 7 evidence lines refused", false, { auth: A.u1, op: "create", path: "scanResults/s1", data: scanDoc({ evidence: ["1", "2", "3", "4", "5", "6", "7"] }), seed: SEED });
S("scanStats: type over 20 chars refused", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ type: rep(21) }) });
S("scanStats: category over 80 chars refused", false, { auth: A.u1, op: "create", path: "scanStats/e1", data: statDoc({ category: rep(81) }) });
S("scanStats: a moderator cannot read the analytics (admin only)", false, { auth: A.mod, op: "get", path: "scanStats/e1", seed: { ...SEED, "scanStats/e1": statDoc({ createdAt: OLD }) } });
S("aiEvents: a moderator cannot read (admin only)", false, { auth: A.mod, op: "get", path: "aiEvents/e1", seed: { ...SEED, "aiEvents/e1": { ok: true, error: "" } } });
S("aiEvents: back-dated event refused", false, { auth: A.u1, op: "create", path: "aiEvents/e1", data: { ok: true, error: "", createdAt: OLD } });
S("scamPatterns: extra field refused", false, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc({ note: "x" }), seed: SEED });
S("scamPatterns: value over 300 refused", false, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc({ value: rep(301) }), seed: SEED });
S("scamPatterns: active must be boolean", false, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc({ active: "yes" }), seed: SEED });
S("scamPatterns: back-dated refused", false, { auth: A.adm, op: "create", path: "scamPatterns/p2", data: patternDoc({ createdAt: OLD }), seed: SEED });
S("complaints: extra field refused", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ priority: "high" }), seed: SEED });
S("complaints: back-dated refused", false, { auth: A.u1, op: "create", path: "complaints/c1", data: complaintDoc({ createdAt: OLD }), seed: SEED });
S("complaints: the owner cannot mark their own complaint resolved", false, { auth: A.u1, op: "update", path: "complaints/c1", patch: { status: "resolved" }, seed: CMP_SEED });
S("complaints: staff cannot set an arbitrary status", false, { auth: A.mod, op: "update", path: "complaints/c1", patch: { status: "banana", reviewedBy: "mod", reviewedAt: ST }, seed: CMP_SEED });
S("incidents: cannot log for another uid", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ uid: "u2" }), seed: SEED });
S("incidents: category over 40 refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ category: rep(41) }), seed: SEED });
S("incidents: contact over 120 refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ contact: rep(121) }), seed: SEED });
S("incidents: back-dated refused", false, { auth: A.u1, op: "create", path: "incidents/i1", data: incidentDoc({ createdAt: OLD }), seed: SEED });
S("quiz: extra field refused", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: 3, total: 5, xp: 30, createdAt: ST, bonus: 1000 } });
S("quiz: negative correct count refused", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: -2, total: 5, xp: -20, createdAt: ST } });
S("quiz: back-dated refused", false, { auth: A.u1, op: "create", path: "quizResults/q1", data: { uid: "u1", correct: 3, total: 5, xp: 30, createdAt: OLD } });
S("xp: first write with an extra field refused", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: 10, quizzes: 1, streak: 1, lastDay: "2026-12-19", badge: "x" }, seed: SEED });
S("xp: first write with an oversize lastDay refused", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: 10, quizzes: 1, streak: 1, lastDay: rep(40) }, seed: SEED });
S("xp: update with an oversize lastDay refused", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 10 }, quizzes: { $inc: 1 }, streak: 1, lastDay: rep(40) }, seed: STAT_SEED });
S("xp: streak 0 refused", false, { auth: A.u1, op: "set_merge", path: "userStatistics/u1", data: { xp: { $inc: 10 }, quizzes: { $inc: 1 }, streak: 0, lastDay: "2026-12-19" }, seed: STAT_SEED });
S("family: guardian e-mail over 254 refused", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ guardianEmail: rep(250) + "@x.com" }), seed: SEED });
S("family: back-dated invite refused", false, { auth: A.u1, op: "create", path: "familyLinks/l1", data: linkDoc({ createdAt: OLD }), seed: SEED });
S("family: the guardian cannot re-point the link to another owner", false, { auth: A.g1, op: "update", path: "familyLinks/l1", patch: { status: "accepted", guardianUid: "g1", ownerUid: "u2" }, seed: LINK_SEED });
S("family: the guardian cannot set any other status", false, { auth: A.g1, op: "update", path: "familyLinks/l1", patch: { status: "declined", guardianUid: "g1" }, seed: LINK_SEED });
S("alert: back-dated alert refused", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ createdAt: OLD }), seed: SEED });
S("alert: cannot alert on behalf of another owner", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ ownerUid: "u2", ownerEmail: "u1@x.com" }), seed: SEED });
S("alert: category over 40 refused", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ category: rep(41) }), seed: SEED });
S("alert: guardianUids must be a list", false, { auth: A.u1, op: "create", path: "emergencyAlerts/a1", data: alertDoc({ guardianUids: "g1" }), seed: SEED });
S("alert: a guardian cannot acknowledge AND edit another field", false, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["g1"] }, category: "changed" }, seed: AL_SEED });
S("alert: a guardian cannot add somebody else's uid alone", false, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["g1", "u9"] } }, seed: { ...AL_SEED, "emergencyAlerts/a1": alertDoc({ createdAt: OLD, guardianUids: ["g1", "g2"], ackBy: [] }) } });
S("alert: a guardian cannot acknowledge on behalf of others only", false, { auth: A.g1, op: "update", path: "emergencyAlerts/a1", patch: { ackBy: { $arrayUnion: ["u9"] } }, seed: { ...AL_SEED, "emergencyAlerts/a1": alertDoc({ createdAt: OLD, guardianUids: ["g1", "g2"], ackBy: ["g2"] }) } });
S("notices: extra field refused", false, { auth: A.adm, op: "create", path: "notifications/n2", data: { ...NOTE, link: "http://evil.example" }, seed: SEED });
S("notices: back-dated refused", false, { auth: A.adm, op: "create", path: "notifications/n2", data: { ...NOTE, createdAt: OLD }, seed: SEED });
S("notices: a moderator cannot delete", false, { auth: A.mod, op: "delete", path: "notifications/n1", seed: { ...SEED, "notifications/n1": { ...NOTE, createdAt: OLD } } });
S("notices: a moderator cannot edit", false, { auth: A.mod, op: "update", path: "notifications/n1", patch: { title: "x" }, seed: { ...SEED, "notifications/n1": { ...NOTE, createdAt: OLD } } });
S("audit: action over 60 refused", false, { auth: A.adm, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, action: rep(61) }, seed: SEED });
S("audit: target over 120 refused", false, { auth: A.adm, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, target: rep(121) }, seed: SEED });
S("audit: e-mail over 254 refused", false, { auth: A.adm, op: "create", path: "adminAuditLogs/l1", data: { ...AUD, email: rep(255) }, seed: SEED });

// ================================================================ round 3: account deletion (privacy)
S("deletion: an author can anonymise their own report", true, { auth: A.u1, op: "update", path: "communityReports/r1", patch: { uid: "deleted" }, seed: REP_SEED });
S("deletion: ...but only to the value 'deleted'", false, { auth: A.u1, op: "update", path: "communityReports/r1", patch: { uid: "u2" }, seed: REP_SEED });
S("deletion: ...and not while changing anything else", false, { auth: A.u1, op: "update", path: "communityReports/r1", patch: { uid: "deleted", status: "verified" }, seed: REP_SEED });
S("deletion: ...and not someone else's report", false, { auth: A.u1, op: "update", path: "communityReports/r3", patch: { uid: "deleted" }, seed: REP_SEED });
S("deletion: an anonymised report can no longer be touched by its former author", false, { auth: A.u1, op: "update", path: "communityReports/r4", patch: { value: "x" }, seed: { ...REP_SEED, "communityReports/r4": reportDoc({ uid: "deleted", status: "verified", createdAt: OLD }) } });
S("deletion: a guardian removes the links that invited their e-mail", true, { auth: A.g1, op: "delete", path: "familyLinks/l2", seed: LINK_SEED });
S("deletion: complaints can be deleted by their author", true, { auth: A.u1, op: "delete", path: "complaints/c1", seed: CMP_SEED });
