# SafeSage upgrade plan: what "9.99 / 10" means here

A rating is an opinion, so each phase has measurable exit criteria. "10/10" is not a verifiable state; the last 0.01 is what only
real users, real devices and time can show (real-world accuracy, Play review outcome, device fragmentation).
Venue: S = sandbox (I run it), C = CI on GitHub (you push, it runs), D = your phone, U = your action (accounts, keys, store).

| Phase | Scope | Exit criteria | Venue | Status |
|---|---|---|---|---|
| 0 Foundation | toolchain survives resets, CI, repo hygiene | `tools/bootstrap.sh` rebuilds checks in one command; CI builds both APKs + unit tests + lint | S, C | tools PASSED (`bash tools/verify/run_all.sh`: 9 checks); CI file written, UNVERIFIED until first run |
| 1 API reliability | vendor-agnostic providers, breakers, failover, kill switch, remote config | failure matrix tested; vendor swap by config; all-down degrades to rules | S | DONE in sandbox (see docs/API_RELIABILITY.md); live vendor tests need your keys |
| 2 Backend + data | rules hardened + emulator tests, App Check, XP / guardian fixes, retention, indexes | rules tests pass in the emulator in CI; abuse paths closed | C, U | DONE in sandbox: 278 scenarios, mutation 141/141, drift check, App Check (39 tests); emulator replay + live App Check rollout pending (C, U); see docs/BACKEND_AND_DATA.md |
| 3 App security + privacy | encrypted prefs, consent, deletion, data map, threat model | checklist closed; privacy policy matches the code | S, D | DONE in sandbox: Keystore-sealed secrets, consent, complete deletion, input caps (found + fixed a hang and a crash), https-only, measured check-up, 82 unit tests, 10-check suite; Keystore binding, consent UI and deletion flow need a phone (D); see docs/APP_SECURITY_AND_PRIVACY.md |
| 4 Detection quality | more scam families, labelled-data pipeline from user reports, calibrated thresholds, metrics dashboard | recall on a NEW blind set (>= 100 samples written by someone else) >= 0.80 at precision >= 0.95 | S, D | |
| 5 Architecture | ViewModel / repository layering, no Firestore in fragments, lint clean | lint 0 errors; layered tests; no behaviour change | S, C | |
| 6 UI / UX / a11y | contrast AA, TalkBack, dark mode, Gujarati / Hindi, onboarding | accessibility scanner clean; 5 real users complete the core flows | D, U | |
| 7 Performance | startup, pagination, R8, baseline profile, cost model | measured startup and memory budgets met on a mid-range phone | D, C | |
| 8 Play readiness | privacy policy, Data Safety, permissions, signed AAB, closed test | store checklist complete; closed-test feedback addressed | U | |
| 9 Final audit | re-run everything, regression, report | all exit criteria evidenced | S, C, D | |
