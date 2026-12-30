# App security and privacy (Phase 3)

## What changed
| Area | Before | Now |
|---|---|---|
| PIN, safe words, trusted contacts on the phone | readable in app storage (a 4-digit PIN hash could be cracked in seconds from a copied file) | sealed with AES-256-GCM using a non-exportable Android Keystore key; each value is bound to its slot; old values migrate automatically; tampered or lost-key values read as "absent" and are counted, never crash |
| Sending scanned content to a server / AI | a per-scan switch only | **informed consent** first (what is sent, to whom, how long it is kept), versioned so a wording change asks again; also a Profile switch; the network layer itself refuses to send without it |
| Account deletion | left reports, complaints, guardian links and local secrets behind | deletes history, quizzes, incidents, complaints, family links (as owner and as guardian), SOS alerts, XP; **anonymises** community reports (uid -> "deleted"); then wipes sealed secrets, the Keystore key, settings and consent on the phone |
| Input from other apps (the share-in is exported) | unlimited size; a 1 MB text hung the engine for over 2 minutes and a repeated `a.` crashed it (`StackOverflowError`) | hard caps (text 5,000, link 2,048 chars), bounded regexes, last-resort safety net that returns an honest **SCAN FAILED**; worst case on 1 MB inputs: 171 ms |
| Network | default settings | cleartext disabled; only system CAs trusted; short links fetched over https only |
| Backup / device transfer | rules file included shared preferences (harmless only because backup was off) | every data domain excluded everywhere; a regression check keeps it that way |
| Security check-up | 12 tickboxes that produced "Strong protection" | a **measured** section (screen lock, Keystore protection level, app lock, USB debugging, common remote-access apps such as AnyDesk / TeamViewer) and the tickboxes honestly labelled "self-reported habits" |

## How it is verified (and what is not)
- 82 JVM unit tests, of which 17 are new here: encryption round-trip / tamper / wrong key / moved-between-slots / garbage input, the storage policy (migration, lost key, broken Keystore fallback), the consent version rule, the remote-app list, and hostile-input robustness (21 input shapes x 5 analysers at 1 MB each, 400 seeded random inputs).
- `tools/verify/check_manifest.py` (part of `bash tools/verify/run_all.sh`, 10 checks): allowBackup / cleartext / debuggable, network config, backup rules, exact permission list, exported components, FLAG_SECURE, no logging calls, no secrets, no cleartext URLs built, `<queries>` matches the code list and QUERY_ALL_PACKAGES is not used.
- Detection accuracy was re-measured after the regex changes: unchanged (47/47, 32/32, 20/20 on the tuned sets; blind set precision 1.00, recall 0.55).
- **Not verified here (needs a phone / Gradle):** the Android Keystore binding (`SecureStore`), the hardware-backed measurement, the consent dialogs, the Profile switch, the real deletion flow against Firestore, `DeviceChecks` on a real device, App Check token flow, and the Gradle build with the new dependencies.

## Findings made during this phase
1. ReDoS / crash in the engine on hostile input (found by my own pathological-input test): fixed, regression-tested.
2. My own `run_all.sh` could print "ALL CHECKS PASSED" while a unit test failed (a shell pipeline hid the exit code): fixed and proved by breaking a test on purpose.
3. A Java-8 incompatibility in new test code was caught by compiling at the project's language level.
4. The check-up overstated what it knew: relabelled and partly replaced by real measurements.

## Residual risks (documented, not hidden)
- A rooted phone with runtime hooking, or malware holding accessibility rights, can still read what the user sees. Out of scope for an app-level control.
- Verified community reports keep the reporter's (random, pseudonymous) uid visible to other signed-in users. Planned fix: split the public view from private ownership (Phase 5 data model).
- Staff sign in with e-mail + password only; Firebase multi-factor sign-in needs Identity Platform (paid plan). Until then: unique strong passwords, one admin account per person, review the audit log.
- Sealed values do not survive a lost Keystore (rare OEM bugs): the app treats them as absent and the user sets the PIN / contacts again.
