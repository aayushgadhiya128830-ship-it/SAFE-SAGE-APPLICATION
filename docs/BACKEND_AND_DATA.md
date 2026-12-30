# Backend and data (Phase 2)

## What the rules now enforce (server side, not just in the app)
| Collection | Key guarantees |
|---|---|
| users | owner edits name / e-mail / lastSeen only; e-mail must be the account's own; an **admin can only flip `suspended`**; nobody can self-un-suspend or add a `role` |
| scanResults | private history; fixed field list, sizes and ranges; cannot be back-dated; owner can only toggle `saved`; **not even admins can read it** |
| scanStats, aiEvents | anonymous telemetry only: no uid, no free text, bounded values; admin-only read |
| communityReports | **suspended users are blocked server-side**; fixed fields, `status` starts `pending`; moderators can only set `verified` / `rejected` |
| complaints, incidents | same style: fixed fields, e-mail must be the sender's, size limits, staff can only resolve |
| userStatistics (XP) | +100 XP max per write, +1 quiz per write, streak +1 max: a forged jump is impossible in one step (see accepted risks) |
| familyLinks, emergencyAlerts | no self-invites, no forged owner e-mail, 1-8 guardians, cannot alert yourself, guardians can only add their own acknowledgement |
| notifications, scamPatterns, appConfiguration | admin-only writes with field validation (https-only backend URLs, ascending thresholds) |
| adminAuditLogs | append-only: nobody can edit or delete an entry |
| anything else | denied |

## How the rules are verified (and what is not)
1. **278 scenarios** (`tools/rules-model/scenarios.mjs`): each is "who, what, on which document, with which data -> allow or deny". They include the exact payloads the apps send, an older-app payload, and the abuse cases.
2. **Model interpreter** (`tools/rules-model/rules_eval.mjs`): runs the scenarios in seconds. It is a strict, home-made model of the rules language, NOT Google's engine. It refuses unsupported syntax instead of guessing.
3. **Mutation testing** (`mutate.mjs`): weakens every `&& clause` of the rules one at a time and requires some scenario to fail. First run: 51 of 145 survived (blind spots); after adding scenarios 141 / 141 are killed (4 documented as behaviour-equivalent).
4. **Drift detector** (`extract_writes.py`): reads the Java code, extracts every field written to each collection and fails if the rules would reject one. 18 write sites, 14 collections, no drift. It proved it can fail (self-test).
5. **Index check**: no query combines a filter and a different-field ordering, so no composite index is needed.
6. **Google's emulator** (`backend/rules-tests`, CI job `firestore-rules-emulator`): replays the same 278 scenarios on the real engine. **Not run yet**: the sandbox cannot download the emulator. Until it passes in CI, treat the rules as model-verified only.

Known limits of the model: it does not analyse query constraints (a `list` query is allowed by the real engine only when its filters imply the rule: reviewed by hand, all current queries do), it ignores request quotas and the exact document-access caching behaviour (the model enforces the 10-call limit conservatively), and it treats a rule error as "deny", like the real engine.

## App Check rollout (stops scripted clients that are not your app)
Code is in: both apps install App Check; the proxy verifies the token (`APPCHECK_MODE`).
1. Firebase console > App Check: register both Android apps with **Play Integrity** (needs the Play-signed SHA-256; for now skip) and note each app's debug token (Logcat prints "Enter this debug secret..." on first run of a debuggable build).
2. Proxy: `APPCHECK_PROJECT_NUMBER` = the project NUMBER (Project settings > General), `APPCHECK_MODE=monitor`. `GET /status` then shows how many requests carry valid tokens (`appcheck_ok`, `appcheck_missing`, `appcheck_invalid_*`).
3. Move to `enforce` only when (a) the numbers show all genuine traffic is valid and (b) users install from Google Play. **Sideloaded APKs (Drive / Telegram) cannot pass Play Integrity**, so enforcing now would lock out your lab-install workflow. Debug builds work once their debug token is registered.
4. Firestore enforcement is a separate switch in the console (App Check > Cloud Firestore > Enforce). Same rule: monitor first.

## Accepted risks (documented, bounded)
- XP is cosmetic and client-computed; the rule bounds it per write but a script could still repeat writes. Real protection would need a server to grade the quizzes. Nothing privileged depends on XP.
- An alert can name any guardian uid; the sender must know the victim's uid (not public). Impact: a junk entry in that user's alert list. Tightening needs a client change (link ids); deferred.
- Rules cannot rate-limit. Volume abuse is addressed by App Check (above) and the proxy's per-user daily limit.
- Reports / complaints keep the author's uid after account deletion (Phase 3 fixes this by anonymising).

## Cost and quota notes (Firebase Spark plan)
Daily free quota: 50k document reads, 20k writes, 20k deletes. Suspension enforcement adds 2 reads to each report / complaint / invite / SOS write (low volume). Admin analytics reads up to 500 + 500 events per open, so keep it to occasional use.
