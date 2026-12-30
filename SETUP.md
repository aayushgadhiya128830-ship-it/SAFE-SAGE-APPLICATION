# SafeSage v6 (Phases 0-3) - after installing

1. Keys: never paste API keys in chat, code or the app. Only as worker secrets (`wrangler secret put NAME`). If one leaks, revoke it at the vendor.
2. Firebase > Firestore > Rules: paste `firestore.rules` > Publish. Older app versions keep working (the suite includes an older-app payload).
3. Proxy (optional; without it the apps use the on-device engine only): `cd backend && wrangler deploy`, set the secrets listed in `wrangler.toml`, put its https URL in
   `SS User/app/src/main/res/values/strings.xml` (`ai_proxy_url`) and its host (or `*.yourdomain.in`) in `ai_proxy_allowed_hosts`.
4. Anthropic needs prepaid credit before any AI call works. Test with your own keys: `ANTHROPIC_API_KEY=... node backend/tests/live_smoke.mjs`.
5. App Check: see docs/BACKEND_AND_DATA.md. Start in `monitor`; do NOT enforce while you distribute APKs by Drive / Telegram.
6. First launch after updating: sealed storage migrates old PIN / safe words / contacts automatically. Test on the phone: set a PIN, add a trusted contact, close and reopen the app, turn on "Allow online second opinion" in Profile (you should see the disclosure), open Profile > Security check-up (the measured section), then delete a test account and confirm you land on the login screen.
6b. Rebuild both apps in Android Studio (new dependencies: Firebase App Check). Gradle sync needs internet.
7. CI (also gives you APKs without a lab PC): push to GitHub; jobs: backend + rules model, Firestore emulator replay, Android build + unit tests + lint.
8. After a sandbox reset: `bash tools/bootstrap.sh`; run every offline check with `bash tools/verify/run_all.sh`.

Docs: docs/APP_SECURITY_AND_PRIVACY.md, docs/DATA_MAP_AND_PLAY_DATA_SAFETY.md, docs/THREAT_MODEL.md, docs/privacy_policy_DRAFT.md, docs/UPGRADE_PLAN.md, docs/API_RELIABILITY.md, docs/BACKEND_AND_DATA.md, AUDIT_REPORT.md (earlier audit).
