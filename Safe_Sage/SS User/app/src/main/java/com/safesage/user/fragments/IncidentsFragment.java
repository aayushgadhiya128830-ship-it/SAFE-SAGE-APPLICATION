package com.safesage.user.fragments;

import android.content.Intent;
import android.net.Uri;

import com.google.firebase.Timestamp;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.UiUtil;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Private incident log + ready-to-share complaint draft for cybercrime.gov.in and your bank. */
public class IncidentsFragment extends ListFragment {
    private static final String[] CATS = {"Digital arrest / fake authority", "UPI / QR fraud", "OTP / bank account fraud",
            "Investment / trading fraud", "Job / task fraud", "Courier / parcel scam", "Remote-access (AnyDesk) fraud",
            "Sextortion / blackmail", "Online shopping / OLX fraud", "Other"};
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    private static class Item {
        DocumentSnapshot d;
        Date when = new Date(0);
    }

    @Override protected String title() { return "Incident log"; }
    @Override protected String actionLabel() { return "+ New"; }

    @Override
    protected void onAction() {
        Dialogs.choose(requireContext(), "What happened?", CATS, which -> {
            final String cat = CATS[which];
            Dialogs.form(requireContext(), "Log incident", new String[]{"Amount lost in Rs (0 if none)",
                    "Scammer's number / UPI ID / link", "What happened? (short)"},
                    new int[]{Dialogs.NUMBER, Dialogs.TEXT, Dialogs.MULTILINE}, "Save", v -> save(cat, v));
        });
    }

    private void save(String cat, String[] v) {
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) return;
        long amount = 0;
        try { amount = v[0].isEmpty() ? 0 : Math.min(Long.parseLong(v[0]), 1000000000L); } catch (Exception ignored) { }
        Map<String, Object> m = new HashMap<>();
        m.put("uid", u.getUid());
        m.put("category", cat);
        m.put("amount", amount);
        m.put("contact", v[1].length() > 120 ? v[1].substring(0, 120) : v[1]);
        m.put("details", v[2].length() > 500 ? v[2].substring(0, 500) : v[2]);
        m.put("status", "open");
        m.put("createdAt", FieldValue.serverTimestamp());
        db.collection("incidents").add(m)
                .addOnSuccessListener(r -> { toast("Incident saved"); reload(); })
                .addOnFailureListener(e -> toast("Could not save. Check your internet"));
    }

    @Override
    protected void load() {
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) { fail("Please log in again"); return; }
        db.collection("incidents").whereEqualTo("uid", u.getUid()).limit(100).get()
                .addOnSuccessListener(snap -> {
                    List<Item> items = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        Item it = new Item();
                        it.d = d;
                        Timestamp t = d.getTimestamp("createdAt");
                        if (t != null) it.when = t.toDate();
                        items.add(it);
                    }
                    Collections.sort(items, (a, b) -> b.when.compareTo(a.when));
                    List<Row> rows = new ArrayList<>();
                    for (final Item it : items) {
                        final DocumentSnapshot d = it.d;
                        String status = d.getString("status") == null ? "open" : d.getString("status");
                        Long amt = d.getLong("amount");
                        int color = "resolved".equals(status) ? R.color.skeu_green
                                : "reported".equals(status) ? R.color.skeu_teal : R.color.skeu_amber;
                        rows.add(Row.item(d.getString("category"),
                                (amt != null && amt > 0 ? "Rs " + amt + " \u00B7 " : "") + UiUtil.when(it.when))
                                .tag(status.toUpperCase(), color).click(() -> options(d, it.when)));
                    }
                    show(rows, "No incidents logged. If you were targeted, tap + New to keep a record and get a complaint draft.");
                })
                .addOnFailureListener(e -> fail("Could not load incidents"));
    }

    private String draft(DocumentSnapshot d, Date when) {
        Long amt = d.getLong("amount");
        StringBuilder sb = new StringBuilder();
        sb.append("CYBER FRAUD COMPLAINT (DRAFT)\n");
        sb.append("Prepared on: ").append(UiUtil.when(new Date())).append("\n");
        sb.append("Incident logged: ").append(UiUtil.when(when)).append("\n");
        sb.append("Type of fraud: ").append(d.getString("category")).append("\n");
        sb.append("Amount lost: ").append(amt != null && amt > 0 ? "Rs " + amt : "None / not applicable").append("\n");
        sb.append("Suspect number / UPI ID / link: ").append(d.getString("contact")).append("\n\n");
        sb.append("What happened:\n").append(d.getString("details")).append("\n\n");
        sb.append("Evidence to attach: screenshots of chats, call log, transaction ID / UTR, bank statement.\n");
        sb.append("Already done: informed bank (yes/no), called 1930 (yes/no).\n");
        sb.append("File at: https://cybercrime.gov.in  |  National Cyber Crime Helpline: 1930\n");
        sb.append("Tell your bank immediately so the transaction can be flagged.");
        return sb.toString();
    }

    private void options(final DocumentSnapshot d, final Date when) {
        Dialogs.choose(requireContext(), "Incident", new String[]{"Share complaint draft", "Open cybercrime.gov.in",
                "Mark as reported", "Mark as resolved", "Delete"}, which -> {
            if (which == 0) {
                Intent s = new Intent(Intent.ACTION_SEND);
                s.setType("text/plain");
                s.putExtra(Intent.EXTRA_TEXT, draft(d, when));
                startActivity(Intent.createChooser(s, "Share complaint draft"));
            } else if (which == 1) {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://cybercrime.gov.in")));
            } else if (which == 2 || which == 3) {
                d.getReference().update("status", which == 2 ? "reported" : "resolved")
                        .addOnSuccessListener(x -> reload()).addOnFailureListener(e -> toast("Could not update"));
            } else {
                Dialogs.confirm(requireContext(), "Delete incident?", "This cannot be undone.", "Delete", () ->
                        d.getReference().delete().addOnSuccessListener(x -> reload())
                                .addOnFailureListener(e -> toast("Could not delete")));
            }
        });
    }
}
