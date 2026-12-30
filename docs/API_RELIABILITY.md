# API reliability (Phase 1)

## Layers (any one can fail without taking the app down)
```
phone  -> [ endpoint list + per-endpoint circuit breaker + retry/back-off ]      network/resilience/*
       -> proxy(ies) (Cloudflare Worker v3)
            -> [ LLM providers in order, per-provider circuit breaker ]           backend/worker.js  (LLM_PROVIDERS)
            -> [ threat-intel sources, each isolated ]                            INTEL_PROVIDERS
       -> if nothing answers: the on-device rules result is shown, marked PARTIAL with the reason
```
The AI is advisory. Losing it never blocks a scan; the app says what is missing instead of pretending.

## Failure matrix
| What breaks | What the user sees | What the system does | Recovery |
|---|---|---|---|
| Vendor out of credit (Anthropic reports it as HTTP 400) | "AI provider has no credit..." (rules result still shown) | next provider; breaker open 10 min | automatic after top-up (one probe) |
| API key revoked / wrong | "AI provider rejected the server credentials" | next provider; breaker open 10 min | set new secret |
| Vendor rate limit (429) | "AI is rate-limited right now" | honours Retry-After (max 10 min), next provider | automatic |
| Vendor outage / overload (5xx, 529) | nothing special if another provider answers | retry with back-off, then next provider; breaker after 3 failures | automatic |
| Slow vendor | "AI service timed out" | 20 s timeout, one retry, next provider | automatic |
| Model returns garbage / non-JSON | "AI returned an unusable answer" | output validated and discarded; never shown | automatic |
| Wrong model name (404) | "AI service unavailable" (detail in /status) | provider marked misconfigured, 10 min | fix config |
| Proxy down / URL moved | "No connection to the AI service" | app fails over to the next allowed URL; breaker | change DNS or admin URL list |
| Everything down | "AI is paused after repeated failures (retry in N s)" | no network call while paused | automatic |
| User daily limit | "Daily AI limit reached" | no failover (it would not help) | next day |
| Request is not from the genuine app (App Check, when enforced) | "This app copy could not be verified..." | proxy answers 401 before any vendor call | install from the official source; see docs/BACKEND_AND_DATA.md |
| Admin kill switch (`aiEnabled` in the admin app, or `AI_ENABLED=0` on the proxy) | "AI is switched off right now" | no vendor calls | flip the switch |

## Switching or adding a vendor (no code change)
Set `LLM_PROVIDERS` (a JSON string) on the proxy; secrets are referenced BY NAME, never pasted:
```json
[{"id":"claude","type":"anthropic","keyEnv":"ANTHROPIC_API_KEY","model":"claude-haiku-5-5"},
 {"id":"claude-b","type":"anthropic","keyEnv":"ANTHROPIC_API_KEY_2","model":"claude-haiku-5-5"},
 {"id":"alt","type":"openai_compatible","keyEnv":"ALT_LLM_API_KEY","baseUrl":"https://your-vendor.example/v1","model":"their-model"}]
```
Order = priority. `"enabled": false` parks an entry. Bad entries are dropped with a warning visible in `GET /status`; invalid JSON falls back to the built-in defaults.
A vendor with a different wire format needs one new entry in `ADAPTERS` (request builder, response parser, error classifier; about 15 lines) plus contract tests.

## Switching the backend host (no app update)
1. Best: own a domain, put `*.yourdomain.in` in `ai_proxy_allowed_hosts` once, serve the proxy at `api.yourdomain.in`. Moving to another cloud later = change DNS.
2. Admin app > Configuration > "AI backend URLs": up to 3 https URLs tried before the built-in one. The user app accepts only hosts compiled into it (`ai_proxy_allowed_hosts`), so a mistyped or hostile URL is ignored. A host outside that list needs an app update, by design: the app sends the user's login token to these hosts.

## Runbook
- AI says "no credit": top up the vendor account; nothing else to do.
- Suspect a leaked key: revoke at the vendor, `wrangler secret put <NAME>`; the old key stops working immediately.
- Check health: `curl -H "X-Admin-Token: ..." https://<proxy>/status` (providers, breaker state, last error code, usage, config warnings; never keys).
- Smoke test after any change: `ANTHROPIC_API_KEY=... node backend/tests/live_smoke.mjs`.

## Honest limits
- Breaker state lives in each Worker isolate's memory: isolates learn failures independently. It only saves time; correctness does not depend on it.
- Only the Anthropic and the OpenAI-compatible adapters exist. The OpenAI-compatible path is tested against mocks only (no key available for a live test).
- Threat-intel sources (Safe Browsing, URLhaus, VirusTotal) are tested against mocks only; each needs its own key.
