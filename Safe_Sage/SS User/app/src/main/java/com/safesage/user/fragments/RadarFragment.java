package com.safesage.user.fragments;

import com.google.android.gms.tasks.Tasks;
import com.google.firebase.Timestamp;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.QuerySnapshot;
import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.ReportDialog;
import com.safesage.user.utils.UiUtil;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Community Scam Radar: moderator-verified threats only. No private data is shown. */
public class RadarFragment extends ListFragment {
    private static class Item {
        String value, label, category;
        Date when = new Date(0);
    }

    private List<Item> items = new ArrayList<>();
    private String filter = "";

    @Override protected String title() { return "Scam Radar"; }
    @Override protected String actionLabel() { return "Menu"; }

    @Override
    protected void onAction() {
        Dialogs.choose(requireContext(), "Scam Radar", new String[]{"Report a scam", "Search the radar", "Clear search"}, which -> {
            if (which == 0) {
                ReportDialog.show(requireContext(), ok ->
                        toast(ok ? "Thanks - sent to moderators for verification" : "Could not send report"));
            } else if (which == 1) {
                Dialogs.form(requireContext(), "Search the radar", new String[]{"Number, link or UPI ID"},
                        new int[]{Dialogs.TEXT}, "Search", v -> { filter = v[0].toLowerCase(Locale.ROOT); render(); });
            } else {
                filter = "";
                render();
            }
        });
    }

    @Override
    protected void load() {
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        Tasks.whenAllSuccess(
                db.collection("communityReports").whereEqualTo("status", "verified").limit(100).get(),
                db.collection("scamPatterns").whereEqualTo("active", true).limit(100).get())
                .addOnSuccessListener(results -> {
                    List<Item> list = new ArrayList<>();
                    Set<String> seen = new HashSet<>();
                    QuerySnapshot reports = (QuerySnapshot) results.get(0);
                    QuerySnapshot patterns = (QuerySnapshot) results.get(1);
                    for (DocumentSnapshot d : reports.getDocuments()) add(list, seen, d, "Community report");
                    for (DocumentSnapshot d : patterns.getDocuments()) add(list, seen, d, "SafeSage threat intel");
                    Collections.sort(list, (a, b) -> b.when.compareTo(a.when));
                    items = list;
                    render();
                })
                .addOnFailureListener(e -> fail("Could not load the radar"));
    }

    private void render() {
        List<Row> rows = new ArrayList<>();
        for (Item it : items) {
            if (!filter.isEmpty() && !it.value.toLowerCase(Locale.ROOT).contains(filter)) continue;
            rows.add(Row.item(it.value, it.label + (it.category == null ? "" : " \u00B7 " + it.category)
                    + (it.when.getTime() > 0 ? " \u00B7 " + UiUtil.when(it.when) : ""))
                    .tag("VERIFIED", R.color.skeu_green));
        }
        show(rows, filter.isEmpty() ? "No verified threats yet. Be the first to report one."
                : "Nothing on the radar matches your search.");
    }

    private void add(List<Item> list, Set<String> seen, DocumentSnapshot d, String label) {
        String v = d.getString("value");
        if (v == null || v.trim().isEmpty() || !seen.add(v.toLowerCase(Locale.ROOT))) return;
        Item it = new Item();
        it.value = v;
        it.label = label;
        it.category = d.getString("category");
        Timestamp t = d.getTimestamp("createdAt");
        if (t != null) it.when = t.toDate();
        list.add(it);
    }
}
