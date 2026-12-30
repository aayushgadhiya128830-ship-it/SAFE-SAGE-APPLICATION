package com.safesage.admin.fragments;

import com.google.firebase.Timestamp;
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

import java.text.DateFormat;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Awareness campaign manager: announcements shown in every user's Alerts & tips. */
public class NoticesFragment extends ListFragment {
    private static final String[] SEV = {"info", "warning", "critical"};
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    @Override protected String title() { return "Announcements"; }
    @Override protected String actionLabel() { return "+ New"; }

    @Override
    protected void onAction() {
        Dialogs.choose(requireContext(), "Severity", new String[]{"Info / tip", "Warning", "Critical alert"}, which -> {
            final String sev = SEV[which];
            Dialogs.form(requireContext(), "New announcement", new String[]{"Title", "Message"},
                    new int[]{Dialogs.TEXT, Dialogs.MULTILINE}, "Publish", v -> {
                        if (v[0].length() < 3 || v[1].length() < 5) { toast("Add a title and message"); return; }
                        Map<String, Object> m = new HashMap<>();
                        m.put("title", v[0].length() > 100 ? v[0].substring(0, 100) : v[0]);
                        m.put("body", v[1].length() > 600 ? v[1].substring(0, 600) : v[1]);
                        m.put("severity", sev);
                        m.put("createdBy", FirebaseAuth.getInstance().getUid());
                        m.put("createdAt", FieldValue.serverTimestamp());
                        db.collection("notifications").add(m).addOnSuccessListener(r -> {
                            AuditRepository.log("announcement_publish", v[0]);
                            toast("Published to all users");
                            reload();
                        }).addOnFailureListener(e -> toast("Publish failed (admin only)"));
                    });
        });
    }

    @Override
    protected void load() {
        db.collection("notifications").orderBy("createdAt", Query.Direction.DESCENDING).limit(50).get()
                .addOnSuccessListener(snap -> {
                    List<Row> rows = new ArrayList<>();
                    for (final DocumentSnapshot d : snap.getDocuments()) {
                        final String title = String.valueOf(d.getString("title"));
                        String sev = d.getString("severity") == null ? "info" : d.getString("severity");
                        Timestamp t = d.getTimestamp("createdAt");
                        String when = t == null ? "" : DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(t.toDate());
                        int color = "critical".equals(sev) ? R.color.skeu_red : "warning".equals(sev) ? R.color.skeu_amber : R.color.skeu_teal;
                        rows.add(Row.item(title, d.getString("body") + "\n" + when + "  (long-press to delete)")
                                .tag(sev.toUpperCase(), color)
                                .longClick(() -> Dialogs.confirm(requireContext(), "Delete announcement?", title, "Delete", () ->
                                        d.getReference().delete().addOnSuccessListener(x -> {
                                            AuditRepository.log("announcement_delete", title);
                                            reload();
                                        }).addOnFailureListener(e -> toast("Delete failed")))));
                    }
                    show(rows, "No announcements yet. Tap + New.");
                })
                .addOnFailureListener(e -> fail("Could not load announcements"));
    }
}
