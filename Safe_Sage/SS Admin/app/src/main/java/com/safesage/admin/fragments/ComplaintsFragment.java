package com.safesage.admin.fragments;

import com.google.firebase.Timestamp;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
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

/** Abuse reports and complaints from users. */
public class ComplaintsFragment extends ListFragment {
    @Override protected String title() { return "Complaints"; }

    @Override
    protected void load() {
        FirebaseFirestore.getInstance().collection("complaints").whereEqualTo("status", "open").limit(100).get()
                .addOnSuccessListener(snap -> {
                    List<Row> rows = new ArrayList<>();
                    for (final DocumentSnapshot d : snap.getDocuments()) {
                        final String subject = String.valueOf(d.getString("subject"));
                        final String message = String.valueOf(d.getString("message"));
                        final String from = String.valueOf(d.getString("email"));
                        Timestamp t = d.getTimestamp("createdAt");
                        String when = t == null ? "" : DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(t.toDate());
                        rows.add(Row.item(subject, from + " \u00B7 " + when).tag("OPEN", R.color.skeu_amber)
                                .click(() -> Dialogs.choose(requireContext(), subject,
                                        new String[]{"Read message", "Mark resolved"}, which -> {
                                            if (which == 0) Dialogs.message(requireContext(), subject, message + "\n\nFrom: " + from);
                                            else resolve(d, subject);
                                        })));
                    }
                    show(rows, "No open complaints.");
                })
                .addOnFailureListener(e -> fail("Could not load complaints"));
    }

    private void resolve(DocumentSnapshot d, String subject) {
        Map<String, Object> m = new HashMap<>();
        m.put("status", "resolved");
        m.put("reviewedBy", FirebaseAuth.getInstance().getUid());
        m.put("reviewedAt", FieldValue.serverTimestamp());
        d.getReference().update(m).addOnSuccessListener(x -> {
            AuditRepository.log("complaint_resolve", subject);
            reload();
        }).addOnFailureListener(e -> toast("Update failed"));
    }
}
