package com.safesage.admin.security;

import android.content.Context;
import android.content.pm.ApplicationInfo;

import com.google.firebase.appcheck.AppCheckProviderFactory;
import com.google.firebase.appcheck.FirebaseAppCheck;
import com.google.firebase.appcheck.debug.DebugAppCheckProviderFactory;
import com.google.firebase.appcheck.playintegrity.PlayIntegrityAppCheckProviderFactory;

/**
 * Firebase App Check: proves to Firestore and to the AI proxy that a request comes from the genuine app.
 * Release (Play-installed) builds use Play Integrity; debuggable builds (Android Studio runs, sideloaded debug APKs) use the
 * debug provider, whose per-install secret must be registered in the Firebase console BEFORE enforcement is switched on.
 * Enforcement is a server-side setting (console for Firestore, APPCHECK_MODE for the proxy); this class only supplies tokens.
 */
public final class AppCheckHelper {
    private AppCheckHelper() {}

    public interface TokenCallback { void onToken(String tokenOrNull); }

    /** Call once from Application.onCreate(). Never throws: a failure here must not stop the app from starting. */
    public static void install(Context app) {
        try {
            boolean debuggable = (app.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            AppCheckProviderFactory factory = debuggable
                    ? DebugAppCheckProviderFactory.getInstance()
                    : PlayIntegrityAppCheckProviderFactory.getInstance();
            FirebaseAppCheck.getInstance().installAppCheckProviderFactory(factory);
        } catch (Exception ignored) {
            // App Check is a protective layer; without it requests simply carry no token
        }
    }

    /** Current App Check token, or null when none can be obtained (the server decides what that means). */
    public static void token(final TokenCallback cb) {
        try {
            FirebaseAppCheck.getInstance().getAppCheckToken(false)
                    .addOnSuccessListener(r -> cb.onToken(r.getToken()))
                    .addOnFailureListener(e -> cb.onToken(null));
        } catch (Exception e) {
            cb.onToken(null);
        }
    }
}
