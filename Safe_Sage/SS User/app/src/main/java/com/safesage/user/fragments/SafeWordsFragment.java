package com.safesage.user.fragments;

import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.security.SafeWordStore;
import com.safesage.user.utils.Dialogs;

import java.util.ArrayList;
import java.util.List;

/** Safe Word identity verification. Words are hashed and stored on this phone only. */
public class SafeWordsFragment extends ListFragment {
    @Override protected String title() { return "Safe Words"; }
    @Override protected String actionLabel() { return "+ Add"; }

    @Override
    protected void onAction() {
        Dialogs.form(requireContext(), "New Safe Word",
                new String[]{"Who is it for? (e.g. Dad, Bank manager)", "Secret word (min 3 characters)"},
                new int[]{Dialogs.TEXT, Dialogs.PASSWORD}, "Save", v -> {
                    if (SafeWordStore.add(requireContext(), v[0], v[1])) { toast("Safe Word saved on this phone"); reload(); }
                    else Dialogs.message(requireContext(), "Not saved", "Enter a name and a word of at least 3 characters.");
                });
    }

    @Override
    protected void load() {
        final List<String> labels = SafeWordStore.labels(requireContext());
        List<Row> rows = new ArrayList<>();
        rows.add(Row.section("Verify a caller"));
        rows.add(Row.item("Ask the caller for their Safe Word", "Tap, then type what they say. Nothing is sent anywhere.")
                .tag("VERIFY", R.color.skeu_teal).click(this::verify));
        rows.add(Row.section("Saved on this phone"));
        for (int i = 0; i < labels.size(); i++) {
            final int idx = i;
            rows.add(Row.item(labels.get(i), "Long-press to delete")
                    .longClick(() -> Dialogs.confirm(requireContext(), "Delete Safe Word?", labels.get(idx),
                            "Delete", () -> { SafeWordStore.remove(requireContext(), idx); reload(); })));
        }
        if (labels.isEmpty()) rows.add(Row.item("No Safe Words yet", "Tap + Add and agree a secret word with your family."));
        show(rows, "");
    }

    private void verify() {
        Dialogs.form(requireContext(), "What word did the caller say?", new String[]{"Spoken word"},
                new int[]{Dialogs.PASSWORD}, "Check", v -> {
                    String who = SafeWordStore.match(requireContext(), v[0]);
                    if (who != null) {
                        Dialogs.message(requireContext(), "MATCH", "The word matches the Safe Word saved for: " + who
                                + ".\nStill be careful with money requests.");
                    } else {
                        Dialogs.message(requireContext(), "NO MATCH - high risk",
                                "This word does not match any saved Safe Word. Treat the caller as an impersonator.\n\n"
                              + "Say: \"I will call you back on your saved number.\" Hang up, then call the real person.\n"
                              + "Do not send money or share codes.");
                    }
                });
    }
}
