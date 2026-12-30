package com.safesage.user.utils;

import android.content.Context;

import com.safesage.user.R;

/** The one place that explains, in plain words, what leaves the phone when online help is used. */
public final class ConsentDialogs {
    private ConsentDialogs() {}

    public static void askOnline(Context c, Runnable onAllow) {
        Dialogs.confirm(c, c.getString(R.string.consent_online_title), c.getString(R.string.consent_online_body),
                c.getString(R.string.consent_online_allow), () -> {
                    Consent.setOnline(c, true);
                    if (onAllow != null) onAllow.run();
                });
    }
}
