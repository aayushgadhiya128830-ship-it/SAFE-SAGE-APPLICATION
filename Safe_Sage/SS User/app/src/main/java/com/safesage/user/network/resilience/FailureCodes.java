package com.safesage.user.network.resilience;

/** Single place that maps proxy / HTTP failures to the shared failure taxonomy and to honest user-facing text. */
public final class FailureCodes {
    private FailureCodes() {}

    /** Maps the proxy's error code (or, failing that, the HTTP status) to a ChainRunner code. */
    public static String codeFor(int http, String proxyCode) {
        switch (proxyCode == null ? "" : proxyCode) {
            case "billing": case "auth_failed": case "rate_limited": case "limit": case "timeout": case "invalid_output":
            case "bad_request": case "ai_disabled": case "all_providers_unavailable": case "app_check": case "app_check_unavailable":
                return proxyCode;
            default:
        }
        if (http == 401) return ChainRunner.UNAUTHORIZED;
        if (http == 429) return ChainRunner.RATE_LIMITED;
        if (http == 400) return ChainRunner.BAD_REQUEST;
        return ChainRunner.UNAVAILABLE;
    }

    /** Honest, specific message for a failure code (never a fake result). */
    public static String friendly(String code, long retryInMs) {
        switch (code == null ? "" : code) {
            case "billing": return "AI provider has no credit (the administrator must top up the account)";
            case "auth_failed": return "AI provider rejected the server credentials";
            case "rate_limited": return "AI is rate-limited right now";
            case "limit": return "Daily AI limit reached";
            case "timeout": return "AI service timed out";
            case "invalid_output": return "AI returned an unusable answer";
            case "bad_request": return "AI request rejected";
            case "unauthorized": return "Sign in again to use AI";
            case "ai_disabled": return "AI is switched off right now";
            case "all_providers_unavailable": return "AI providers are down, try again later";
            case "app_check": return "This app copy could not be verified (install SafeSage from the official source)";
            case "app_check_unavailable": return "App verification is temporarily unavailable, try again shortly";
            case "network": return "No connection to the AI service";
            case "not_configured": return "AI is not configured";
            case "circuit_open": return "AI is paused after repeated failures"
                    + (retryInMs > 0 ? " (retry in about " + Math.max(1, retryInMs / 1000) + " s)" : "");
            default: return "AI service unavailable";
        }
    }
}
