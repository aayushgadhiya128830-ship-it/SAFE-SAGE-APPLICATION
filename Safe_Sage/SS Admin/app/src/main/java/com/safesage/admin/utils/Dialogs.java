package com.safesage.admin.utils;

import android.content.Context;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.safesage.admin.R;

/** Small helpers so every screen can ask for input without extra layouts. */
public final class Dialogs {
    private Dialogs() {}

    public interface FormCallback { void onSubmit(String[] values); }
    public interface IndexCallback { void onPick(int index); }

    private static int dp(Context c, int v) { return (int) (v * c.getResources().getDisplayMetrics().density); }

    /** Text form. inputTypes: android.text.InputType constants (one per field). */
    public static void form(Context ctx, String title, String[] hints, int[] inputTypes,
                            String positive, FormCallback cb) {
        form(ctx, title, hints, inputTypes, positive, cb, null);
    }

    /** Same as above; onCancel runs when the user cancels or dismisses the dialog. */
    public static void form(Context ctx, String title, String[] hints, int[] inputTypes,
                            String positive, FormCallback cb, final Runnable onCancel) {
        LinearLayout box = new LinearLayout(ctx);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(ctx, 20), dp(ctx, 8), dp(ctx, 20), 0);
        final EditText[] fields = new EditText[hints.length];
        for (int i = 0; i < hints.length; i++) {
            EditText e = new EditText(ctx);
            e.setHint(hints[i]);
            e.setInputType(inputTypes[i]);
            e.setBackgroundResource(R.drawable.bg_neu_inset);
            e.setPadding(dp(ctx, 14), dp(ctx, 12), dp(ctx, 14), dp(ctx, 12));
            e.setTextColor(androidx.core.content.ContextCompat.getColor(ctx, R.color.skeu_text_primary));
            e.setHintTextColor(androidx.core.content.ContextCompat.getColor(ctx, R.color.skeu_text_secondary));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.topMargin = dp(ctx, 12);
            box.addView(e, lp);
            fields[i] = e;
        }
        new MaterialAlertDialogBuilder(ctx)
                .setTitle(title)
                .setView(box)
                .setNegativeButton("Cancel", (d, w) -> { if (onCancel != null) onCancel.run(); })
                .setOnCancelListener(d -> { if (onCancel != null) onCancel.run(); })
                .setPositiveButton(positive, (d, w) -> {
                    String[] out = new String[fields.length];
                    for (int i = 0; i < fields.length; i++) out[i] = fields[i].getText().toString().trim();
                    cb.onSubmit(out);
                })
                .show();
    }

    public static final int TEXT = InputType.TYPE_CLASS_TEXT;
    public static final int MULTILINE = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE;
    public static final int EMAIL = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS;
    public static final int PASSWORD = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD;
    public static final int NUMBER = InputType.TYPE_CLASS_NUMBER;
    public static final int NUMBER_PASSWORD = InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD;

    public static void confirm(Context ctx, String title, String message, String positive, Runnable onYes) {
        new MaterialAlertDialogBuilder(ctx)
                .setTitle(title)
                .setMessage(message)
                .setNegativeButton("Cancel", null)
                .setPositiveButton(positive, (d, w) -> onYes.run())
                .show();
    }

    public static void choose(Context ctx, String title, String[] items, IndexCallback cb) {
        new MaterialAlertDialogBuilder(ctx)
                .setTitle(title)
                .setItems(items, (d, which) -> cb.onPick(which))
                .show();
    }

    public static void message(Context ctx, String title, String message) {
        new MaterialAlertDialogBuilder(ctx)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton("OK", null)
                .show();
    }
}
