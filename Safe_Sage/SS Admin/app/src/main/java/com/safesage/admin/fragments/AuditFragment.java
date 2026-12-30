package com.safesage.admin.fragments;

import com.google.firebase.Timestamp;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.Query;
import com.safesage.admin.base.ListFragment;
import com.safesage.admin.models.Row;

import java.text.DateFormat;
import java.util.ArrayList;
import java.util.List;

public class AuditFragment extends ListFragment {
    @Override protected String title() { return "Audit log"; }

    @Override
    protected void load() {
        FirebaseFirestore.getInstance().collection("adminAuditLogs")
                .orderBy("createdAt", Query.Direction.DESCENDING).limit(100).get()
                .addOnSuccessListener(snap -> {
                    List<Row> rows = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        Timestamp t = d.getTimestamp("createdAt");
                        String when = t == null ? "" : DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(t.toDate());
                        rows.add(Row.item(d.getString("action") + " - " + d.getString("target"),
                                d.getString("email") + " \u00B7 " + when));
                    }
                    show(rows, "No admin actions recorded yet.");
                })
                .addOnFailureListener(e -> fail("Could not load the audit log"));
    }
}
