# SafeSage (SS User + SS Admin) - security-module audit and upgrade report

Status: **PARTIALLY COMPLETED**. Detection is now evidence-based, honest about what it did not check, and measured.
It is still a heuristic, advisory tool: it is NOT a "genuine security platform" in the sense of a vulnerability scanner or
threat-intelligence service, and parts of the spec do not apply to this app (section 9). Nothing below is claimed beyond its evidence.

Method: source inspection of both apps, then execution (JDK 17 compile at Java-8 level against the real Android API jar with
hand-written stand-ins for Firebase/AndroidX/ZXing/ML Kit; **no Android build or device run was possible here**), labelled data sets,
local TLS/HTTP servers and live calls to api.anthropic.com. A sandbox reset happened mid-work: code was rebuilt from the last
delivered zip and every number marked "re-measured" was produced again after the rebuild.

## 1. Architecture (inspected)
- SS User (com.safesage.user): Java/XML, Firebase Auth + Firestore, bottom-nav fragments. Detection = `risk/RiskEngine` (pure Java), optional Claude via a proxy, new `risk/LinkIntel` for network checks.
- SS Admin (com.safesage.admin): staff gate via `admins/{uid}` document, Firestore-backed threat list, report moderation, user suspend, analytics, config, audit log.
- One Firebase project / one Firestore DB. Admin-published threat entries feed the user engine (`scamPatterns` -> `PatternSync`).
- Authorization is enforced by `firestore.rules`, not by hidden buttons. Rules were reviewed by reading; they were NOT run in the Firebase emulator.

## 2. Module inventory (25 inspected)
| # | Module | Original state | Now | Verified by |
|---|---|---|---|---|
| 1 | Message scanner | keyword weights; LOW label read as "safe" | evidence list, verdict, checks run / not run | unit + 4 corpora |
| 2 | Link scanner (static) | lexical rules only | + brand / look-alike / punycode / shortener rules | unit + corpora |
| 3 | Link **Deep check** | did not exist | DNS, TLS cert validation, RDAP domain age, short-link expansion, SSRF guard | 35 controlled tests (PASSED) |
| 4 | QR scanner | decode + same rules | unchanged decode path | NOT VERIFIED (needs device camera) |
| 5 | Screenshot scanner | on-device OCR + rules | unchanged | NOT VERIFIED (needs device) |
| 6 | Job / investment | rules | rules + group / earnings signals | corpora |
| 7 | Phone number check | format heuristics | same, 140-series / foreign / patterned | unit |
| 8 | UPI ID check | format + handle list | same | unit |
| 9 | AI second opinion (Claude) | request sent, no failover, billing error mis-handled | dual-key failover, validation, caching, usage counters | mocked 16/16; live: BLOCKED (no credit) |
| 10 | External threat intel | did not exist | Safe Browsing / URLhaus / VirusTotal lookups in the proxy | mocks only; NOT VERIFIED live (no keys, no network) |
| 11 | Scam Coach | canned guidance | unchanged (informational) | unit |
| 12 | Safe Word | PBKDF2 hash, local | unchanged | unit |
| 13 | App PIN lock | attempt counter lived in memory (reset by killing the app) | counter + back-off persisted | back-off maths unit-tested; persistence NOT VERIFIED on device |
| 14 | Security check-up | self-reported checklist | unchanged, clearly a self-assessment | n/a |
| 15 | "Digital Safety Score" | XP-based, named like a measurement | renamed "Safety Learning Score" | n/a |
| 16 | Radar / report pipeline | functional | unchanged | NOT VERIFIED live (Firestore) |
| 17-25 | Admin: threats, report moderation, users, analytics, config, announcements, audit log, staff roles, complaints | functional | analytics now shows verdict mix and partial-scan rate | NOT VERIFIED live (Firestore); rules not emulator-tested |

Counts: verified working 4 (#3, #11, #12, #13 logic) | partially working 5 (#1, #2, #6, #7, #8: limited recall, see 4) |
implemented but not verifiable here 13 (#4, #5, #10, #16, #17-25) | blocked 1 (#9) | static / self-reported 2 (#14, #15) |
simulated or hardcoded results that fabricate a finding: **0 found**.

## 3. What was wrong (root causes)
1. Reliability: additive scoring where most single scam signals (<=25) stayed below the "suspicious" threshold of 30. Measured on blind data: recall 0.44 overall / 0.25 on messages.
2. Integrity: "LOW RISK" for anything unmatched, and no record of what was not checked. A scam could display as low risk with no caveat.
3. False positives: safety advice ("never share your OTP") and OTP notifications scored as scams.
4. AI path: provider billing failure (HTTP 400 "credit balance too low") was classified as a plain bad request, so no failover and no clear error.
5. Brute force: PIN attempt counter was in memory only.
6. No network evidence of any kind for links (domain age, DNS, certificate).

## 4. Detection accuracy (message / link / UPI / phone engine, threshold score >= 30)
Synthetic, author-written data (limits in section 8). Re-measured after the rebuild.
| Set | Role | TP | FP | TN | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| dev (94) | used for tuning | 47 | 0 | 47 | 0 | 1.00 | 1.00 |
| holdout (64) | blind on first run only; later used to fix generic gaps | 32 | 0 | 32 | 0 | 1.00 | 1.00 |
| adversarial (39) | used for a 2nd tuning round | 20 | 0 | 19 | 0 | 1.00 | 1.00 |
| **blind2 (40)** | **never used for tuning** | 11 | 0 | 20 | 9 | **1.00** | **0.55** (messages 0.44, links 1.00) |

Read this as: perfect numbers on the first three sets only show the rules fit what I wrote. **The only unbiased estimate is blind2: no false alarms, but about
half of unfamiliar scam messages are missed**, and those 9 misses are labelled "NO INDICATORS FOUND" (never "safe"; the result now says
the rules recognised only about half of unfamiliar wording). With the HIGH-only threshold (>= 60) blind2 recall is 0.30.
Earlier measurements on the pre-fix engine (made before the sandbox reset, not re-runnable): dev recall 0.72 / precision 1.00; hold-out recall 0.44 (messages 0.25), F1 0.60; first adversarial run: message recall 0.40, precision 0.86.
Claude's contribution to recall is NOT measured: both keys have no credit (section 6).

## 5. Network checks (new `LinkIntel`) - tests
PASSED 35/35 against controlled servers: CA-signed valid cert accepted; self-signed rejected; CA-signed expired rejected via the real JSSE exception; directly-trusted expired cert still flagged (found and fixed a platform quirk); hostname mismatch; connection refused; silent server -> bounded timeout; wildcard rules; RDAP parser (incl. no invented date); SSRF guard for 15 address classes; end-to-end deep check; RDAP outage -> PARTIAL + INCONCLUSIVE; redirect loop bounded; short-link expansion.
Live (this sandbox): DNS NXDOMAIN detection with control lookup PASSED. TLS to github.com / api.anthropic.com completed, **but the certificate seen was issued by the sandbox's egress-gateway CA, so that is not evidence about those sites' real certificates**. RDAP (rdap.org) is unreachable from the sandbox: reported as "unavailable", correctly never as a result. **Live RDAP, live public-CA validation and the Android runtime of these checks are NOT VERIFIED.**
Design: only on user tap, TLS handshake only (site sees the phone's IP), private/reserved addresses refused, port 443 only, a failed check is recorded as "not verified" and prevents a clean verdict.

## 6. Anthropic Claude integration
- Both provided keys authenticate (GET /v1/models: HTTP 200, 15 models incl. claude-haiku-5-5).
- **Both keys fail every message request: "Your credit balance is too low" (HTTP 400, invalid_request_error). BLOCKED.** I could not measure Claude's accuracy, latency or cost. Add credit at console.anthropic.com > Plans & Billing.
- Worker v2 (`backend/worker.js`): primary + secondary key, failover only on auth / billing / persistent 429 / 5xx / timeout; bounded retries; 20 s timeout; model output validated and clamped; prompt-injection delimiters; 2000-char cap; hashed-key response cache; per-user daily limit; usage counters (tokens, failures, failovers, billing errors) readable via GET /status with an admin token; keys only in worker secrets; errors never include keys or upstream bodies.
- Live checks PASSED: broken primary + valid secondary -> secondary used; both broken -> `auth_failed` after exactly 2 calls, no key in error; 5 ms timeout -> `timeout`; both valid keys -> `billing` after exactly 2 calls.
- Claude is advisory only: its output is labelled "AI opinion (unverified)", can raise but never lower the score, and can never produce "no indicators". If the call fails the scan is marked PARTIAL and says why.
- **The two keys were pasted in chat: rotate both now**, then set the new ones only as worker secrets.

## 7. Security findings
| Sev | Finding | Status |
|---|---|---|
| Critical (operational) | Two live API keys exposed in plain text in chat | OPEN - rotate and set a spend limit |
| Medium | Result integrity: unmatched content shown as LOW RISK | FIXED (verdicts, checks list, caveat) |
| Medium | PIN brute force counter reset by killing the app | FIXED in code (persisted + back-off); device test pending |
| Medium | AI billing errors not failing over / not reported | FIXED + tested |
| Medium | Firestore rules not exercised in the emulator | OPEN |
| Medium | No attestation (App Check) on Firestore / proxy: scripted abuse of the public API key | OPEN |
| Low | `userStatistics` client-writable (XP self-grant) | OPEN (gamification only) |
| Low | `emergencyAlerts.guardianUids` can name arbitrary users (spam) | OPEN |
| Low | Expiry check relied only on the platform for directly trusted certs | FIXED in new code |
| Info | `google-services.json` API key is public by design; restrict it in Google Cloud | OPEN |
Not found: hardcoded secrets in the project (scanned every shipped file for Anthropic key prefixes: none), plaintext passwords, exported components beyond the launcher.

## 8. Limits of the evidence
Data sets are synthetic and written by the same author as the rules (shared vocabulary inflates results); sizes are small (about 40-95 samples each); no real phishing feed or real user data was available (sandbox network allow-list); the Android app was not built or run; no Firestore emulator; precision/recall must not be quoted as real-world accuracy.

## 9. Spec items NOT implemented, and why
- Web-app vulnerability scanning (SQLi, XSS, CSRF, SSRF, RCE, LFI/RFI, IDOR...), port scanning, exposed-service and cloud-resource scanning: no such module exists in either app, and active probing of third-party systems needs written authorisation per target. A consumer scam-protection app should not ship an attack tool. If you want this, build it as a separate authorised-scope tool.
- Dependency/CVE scanning (OSV/NVD): applies to your own build, not to end users; run it in CI (OSV-Scanner / `gradle dependencyCheck`).
- Malware / file scanning, e-mail header spoofing analysis, breach checks: not present; real malware detection needs a signature or reputation service (key required).
- Transaction fraud, session / device / location monitoring: the apps process no payments; device and location collection would need explicit consent flows and Play policy review. Existing login events live in Firebase Auth.
- Automated response (lock modules, force re-auth): not built; the suspend / feature-flag controls exist and are admin-initiated, which is the policy the spec itself recommends.

## 10. Production readiness: NO
Blocking: rotate keys and add credit; deploy and test the proxy; Firestore rules emulator tests; Android build + device tests (camera, OCR, share-in, deep check on mobile data); App Check; replace the synthetic corpora with real, consented data before any accuracy claim; Play Data Safety / privacy policy.

## 11. Prioritised plan
Critical: rotate keys. High: add credit, deploy worker, device-test deep check and PIN lock, Firestore emulator tests. Medium: App Check, collect real labelled samples (user "report" button is the source), add reputation sources (keys), expand rules for the scam types blind2 exposed (romance, gift-card, WhatsApp-code theft, sextortion, rent / challan / Aadhaar-fee). Low: XP rules hardening, guardian-link validation.
