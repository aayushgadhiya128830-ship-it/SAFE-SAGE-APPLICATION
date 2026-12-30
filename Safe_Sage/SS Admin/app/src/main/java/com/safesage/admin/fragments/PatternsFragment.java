package com.safesage.admin.fragments;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.Query;
import com.safesage.admin.R;
import com.safesage.admin.base.ListFragment;
import com.safesage.admin.models.Row;
import com.safesage.admin.repositories.AuditRepository;
import com.safesage.admin.utils.Dialogs;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Threat intelligence manager: URLs, numbers, UPI IDs and keywords that user apps check against. */
public class PatternsFragment extends ListFragment {
    private static final String[] TYPES = {"url", "phone", "upi", "keyword"};
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();
    private List<DocumentSnapshot> docs = new ArrayList<>();
    private String filter = "";

    @Override protected String title() { return "Threat intel"; }
    @Override protected boolean hasBack() { return false; }
    @Override protected String actionLabel() { return "Menu"; }

    @Override
    protected void onAction() {
        Dialogs.choose(requireContext(), "Threat intel", new String[]{"Add a threat", "Search threats", "Clear search"}, which -> {
            if (which == 0) add();
            else if (which == 1) Dialogs.form(requireContext(), "Search threats", new String[]{"Value, type or category"},
                    new int[]{Dialogs.TEXT}, "Search", v -> { filter = v[0].toLowerCase(Locale.ROOT); render(); });
            else { filter = ""; render(); }
        });
    }

    private void add() {
        Dialogs.choose(requireContext(), "Type of threat", new String[]{"Link / domain", "Phone number", "UPI ID", "Keyword / phrase"},
                which -> {
                    final String type = TYPES[which];
                    Dialogs.form(requireContext(), "Add " + type,
                            new String[]{"Value (domain, number, UPI ID, phrase)", "Category (e.g. KYC fraud)", "Severity 1-100 (default 40)"},
                            new int[]{Dialogs.TEXT, Dialogs.TEXT, Dialogs.NUMBER}, "Publish", v -> save(type, v));
                });
    }

    private void save(String type, String[] v) {
        String value = v[0].toLowerCase(Locale.ROOT).trim();
        if (value.length() < 4 || value.length() > 200) { toast("Value must be 4-200 characters"); return; }
        int sev = 40;
        try { sev = Math.max(1, Math.min(100, Integer.parseInt(v[2]))); } catch (Exception ignored) { }
        Map<String, Object> m = new HashMap<>();
        m.put("type", type);
        m.put("value", value);
        m.put("category", v[1].isEmpty() ? "General" : v[1]);
        m.put("severity", sev);
        m.put("active", true);
        m.put("createdBy", FirebaseAuth.getInstance().getUid());
        m.put("createdAt", FieldValue.serverTimestamp());
        db.collection("scamPatterns").add(m).addOnSuccessListener(r -> {
            AuditRepository.log("threat_publish", value);
            toast("Published");
            reload();
        }).addOnFailureListener(e -> toast("Save failed (admin only)"));
    }

    @Override
    protected void load() {
        db.collection("scamPatterns").orderBy("createdAt", Query.Direction.DESCENDING).limit(300).get()
                .addOnSuccessListener(snap -> { docs = snap.getDocuments(); render(); })
                .addOnFailureListener(e -> fail("Could not load threat entries"));
    }

    private void render() {
        List<Row> rows = new ArrayList<>();
        for (final DocumentSnapshot d : docs) {
            final String value = String.valueOf(d.getString("value"));
            Boolean a = d.getBoolean("active");
            final boolean active = a == null || a;
            Long sev = d.getLong("severity");
            String meta = d.getString("type") + " \u00B7 " + d.getString("category") + " \u00B7 severity " + (sev == null ? 40 : sev);
            if (!filter.isEmpty() && !(value + " " + meta).toLowerCase(Locale.ROOT).contains(filter)) continue;
            rows.add(Row.item(value, meta)
                    .tag(active ? "ACTIVE" : "OFF", active ? R.color.skeu_green : R.color.skeu_slate)
                    .click(() -> d.getReference().update("active", !active).addOnSuccessListener(x -> {
                        AuditRepository.log(active ? "threat_disable" : "threat_enable", value);
                        reload();
                    }).addOnFailureListener(e -> toast("Update failed")))
                    .longClick(() -> Dialogs.confirm(requireContext(), "Delete entry?", value, "Delete", () ->
                            d.getReference().delete().addOnSuccessListener(x -> {
                                AuditRepository.log("threat_delete", value);
                                reload();
                            }).addOnFailureListener(e -> toast("Delete failed")))));
        }
        show(rows, filter.isEmpty() ? "No threat entries yet. Tap Menu > Add a threat.\nTap an entry to enable/disable, long-press to delete."
                : "No threat matches your search.");
    }
}
