# Data map (what SafeSage actually stores, derived from the code and the rules) and a Play Data Safety draft

## On the phone
| Data | Where | Protection |
|---|---|---|
| PIN hash + salt, safe-word hashes and labels, trusted contacts (names, numbers) | app storage | sealed with a Keystore key; excluded from backup and device transfer |
| Settings (dark mode, large text, statistics switch, check-up ticks) | app storage | not sensitive |
| Consent record (disclosure version + time) | app storage | not sensitive |

## In the cloud (Firebase, per user; "who can read" is enforced by the rules)
| Collection | Fields | Purpose | Readable by | Retention |
|---|---|---|---|---|
| Auth | e-mail, password hash (Google), uid, sign-in times | account | Google (processor), the user | until account deletion |
| users | email, displayName, createdAt, lastSeen, suspended | profile, moderation | owner, staff | until deletion |
| scanResults | uid, **preview (first 90 characters of what was scanned)**, score, verdict, category, evidence lines, timestamps, saved | private scan history | owner only | until the user deletes it or the account |
| scanStats, aiEvents | anonymous: type, category, level, score, day, verdict / ok + error code (no uid, no content) | product statistics | admins | no expiry yet (a TTL policy is a later step); opt-out in Profile |
| communityReports | uid, type, value (the reported number / link / UPI id), note, status | community radar | owner; **everyone once verified (incl. the pseudonymous uid)**; staff | kept after account deletion with uid replaced by "deleted" |
| complaints | uid, email, subject, message, status | support | owner, staff | deleted with the account |
| incidents | uid, category, amount, contact, details, status | personal incident log | owner only | deleted with the account |
| quizResults, userStatistics | uid, scores, xp, streak | learning progress | owner only | deleted with the account |
| familyLinks, emergencyAlerts | owner / guardian e-mails and uids, status, SOS category, acknowledgements | Family Guard | the two parties | deleted with the account (links also from the guardian side) |
| notifications, scamPatterns, appConfiguration, adminAuditLogs | admin-managed content (no personal data except staff e-mail in the audit log) | app operation | signed-in users / admins | audit log is append-only |

## When the user chooses "online second opinion" (consent required)
Only the scanned text or link (at most 2,000 characters) goes to the SafeSage proxy (Cloudflare), which forwards it to an AI provider (currently Anthropic) and, for links, to Google Safe Browsing, abuse.ch URLhaus and VirusTotal if configured. The proxy keeps a per-user daily counter and caches the AI's answer (which can quote the text) for up to 6 hours under a hash key; it does not write content to logs.
"Deep check" on a link contacts the website (TLS handshake: the site sees the phone's IP) and rdap.org (the domain name), after an explicit confirmation.

## Permissions
INTERNET, ACCESS_NETWORK_STATE. The QR scanner library asks for CAMERA at the moment of scanning. No location, contacts, SMS, call log or storage access. The check-up looks for six named remote-access apps only (declared as package queries).

## Google Play Data Safety: DRAFT answers (verify against the final build and Play's current form)
- Collected: **Email address** (required, account), **Name** (optional), **Other user-generated content** (scan previews, reports, complaints, incidents), **App activity / in-app actions** (anonymous statistics, opt-out), **Device or other IDs** (Firebase installation identifiers used by Auth / App Check).
- Shared with third parties: scanned text or links, only when the user opts in per scan, with an AI provider and threat databases for app functionality. Not sold. Not used for ads.
- Security practices: data encrypted in transit (TLS only, cleartext disabled); the user can request deletion in the app (Profile > Delete account); independent security review: not yet.
- Not collected: location, contacts, messages, photos (images chosen for text recognition are processed on the device), financial information, health information.
