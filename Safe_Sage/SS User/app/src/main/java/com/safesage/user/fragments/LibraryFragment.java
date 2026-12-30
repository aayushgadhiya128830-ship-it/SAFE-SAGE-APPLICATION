package com.safesage.user.fragments;

import android.content.Intent;

import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.ScamLibrary;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Offline scam encyclopedia. */
public class LibraryFragment extends ListFragment {
    private String filter = "";

    @Override protected String title() { return "Scam Library"; }
    @Override protected String actionLabel() { return "Search"; }

    @Override
    protected void onAction() {
        Dialogs.form(requireContext(), "Search scams", new String[]{"Word (empty = all)"},
                new int[]{Dialogs.TEXT}, "Search", v -> { filter = v[0].toLowerCase(Locale.ROOT); reload(); });
    }

    @Override
    protected void load() {
        List<Row> rows = new ArrayList<>();
        for (final ScamLibrary.Entry e : ScamLibrary.all()) {
            String hay = (e.title + " " + e.summary + " " + e.how).toLowerCase(Locale.ROOT);
            if (!filter.isEmpty() && !hay.contains(filter)) continue;
            rows.add(Row.item(e.title, e.summary).tag("READ", R.color.skeu_teal).click(() ->
                    Dialogs.choose(requireContext(), e.title, new String[]{"Read guide", "Share guide"}, which -> {
                        if (which == 0) Dialogs.message(requireContext(), e.title, e.fullText());
                        else {
                            Intent s = new Intent(Intent.ACTION_SEND);
                            s.setType("text/plain");
                            s.putExtra(Intent.EXTRA_TEXT, e.title + "\n\n" + e.fullText());
                            startActivity(Intent.createChooser(s, "Share guide"));
                        }
                    })));
        }
        show(rows, "No guide matches your search.");
    }
}
