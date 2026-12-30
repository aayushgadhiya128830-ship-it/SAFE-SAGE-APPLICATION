# Threat model (concise)

Assets: scanned content, trusted contacts, PIN and safe words, user accounts, admin powers, the threat list's integrity, AI credit and quota, the Firebase quota.
Actors: scammers; a malicious app on the same phone; a thief; whoever abuses the public API key; a rogue or compromised admin; AI or threat-intel vendors.

| # | Threat | Control | Status |
|---|---|---|---|
| 1 | Eavesdropping on scans in transit | TLS only, cleartext disabled, system CAs only | mitigated (config checked statically) |
| 2 | Scanned content kept or leaked at the proxy | consent, no content logging, hashed cache key, 6 h cache, vendor terms disclosed | partly: vendor retention is outside our control |
| 3 | Thief copies app files to crack the PIN | Keystore-sealed hash, no backup / transfer | mitigated in code and unit tests; device verification pending |
| 4 | PIN guessing on the phone | persisted back-off, sign-out after 8 failures | mitigated; device verification pending |
| 5 | Another app floods the exported share-in with huge text | size caps, bounded regexes, SCAN FAILED fallback | mitigated and regression-tested |
| 6 | Hostile or mistyped backend URL set remotely | rules validate https and max 3; the app accepts only compiled-in hosts | mitigated, tested |
| 7 | Compromised admin account | immutable audit log; admin can only suspend users, not edit them; no MFA | **open** (MFA needs a paid plan) |
| 8 | Scripted abuse with the public Firebase key | rules validate every field and size, per-user daily AI limit, App Check (monitor first) | partial until App Check is enforced |
| 9 | A suspended user keeps writing via a modified client | suspension checked in the rules | mitigated, tested |
| 10 | Tampering with one's own scan history or score | rules: only `saved` can change | mitigated, tested |
| 11 | Data left behind after deleting the account | deletion + anonymisation + local wipe | mitigated in code and rules; live flow unverified |
| 12 | Vendor outage, empty credit, revoked key | provider failover, breakers, honest errors, kill switch | mitigated, tested (Phase 1) |
| 13 | Prompt injection through scanned text | delimiters, output validation, AI cannot lower a score or call anything safe | mitigated; live test pending credit |
| 14 | A repackaged copy of the app uses the real backend | App Check with Play Integrity | **open until enforced** (not while APKs are shared by Drive / Telegram) |
| 15 | Rooted phone with runtime hooking, accessibility malware | none at app level | out of scope, documented |
| 16 | Reporter pseudonym visible on verified reports | none yet | open, low |
