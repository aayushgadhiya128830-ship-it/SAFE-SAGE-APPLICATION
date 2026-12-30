package com.safesage.user.utils;

import android.content.Context;

import com.safesage.user.repositories.ScanRepository;

/** "Report a scam" flow used by Community Scam Radar. */
public final class ReportDialog {
    private ReportDialog() {}

    private static final String[] LABELS = {"Link / website", "Phone number", "UPI ID", "QR code", "Message / other"};
    private static final String[] TYPES = {"url", "phone", "upi", "qr", "text"};

    public interface Done { void onDone(boolean ok); }

    public static void show(Context ctx, Done done) {
        Dialogs.choose(ctx, "What are you reporting?", LABELS, which -> {
            final String type = TYPES[which];
            Dialogs.form(ctx, "Report " + LABELS[which].toLowerCase(),
                    new String[]{"The number / link / ID / text", "What happened? (optional)"},
                    new int[]{Dialogs.TEXT, Dialogs.MULTILINE}, "Send", values -> {
                        if (values[0].length() < 4) {
                            Dialogs.message(ctx, "Too short", "Please enter at least 4 characters.");
                            return;
                        }
                        new ScanRepository().report(type, values[0], values[1],
                                ok -> done.onDone(true), e -> done.onDone(false));
                    });
        });
    }
}
