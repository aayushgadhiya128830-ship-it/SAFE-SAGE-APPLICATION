package com.safesage.user.fragments;

import com.google.firebase.Timestamp;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.Query;
import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.UiUtil;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;

/** Security announcements published by admins. */
public class NotificationsFragment extends ListFragment {
    @Override protected String title() { return "Alerts & tips"; }

    @Override
    protected void load() {
        FirebaseFirestore.getInstance().collection("notifications")
                .orderBy("createdAt", Query.Direction.DESCENDING).limit(40).get()
                .addOnSuccessListener(snap -> {
                    List<Row> rows = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        final String title = d.getString("title") == null ? "" : d.getString("title");
                        final String body = d.getString("body") == null ? "" : d.getString("body");
                        String sev = d.getString("severity") == null ? "info" : d.getString("severity");
                        Timestamp t = d.getTimestamp("createdAt");
                        String when = t == null ? "" : UiUtil.when(new Date(t.toDate().getTime()));
                        int color = "critical".equals(sev) ? R.color.skeu_red
                                : "warning".equals(sev) ? R.color.skeu_amber : R.color.skeu_teal;
                        rows.add(Row.item(title, body + (when.isEmpty() ? "" : "\n" + when))
                                .tag(sev.toUpperCase(), color)
                                .click(() -> Dialogs.message(requireContext(), title, body)));
                    }
                    show(rows, "No announcements right now.");
                })
                .addOnFailureListener(e -> fail("Could not load alerts"));
    }
}
