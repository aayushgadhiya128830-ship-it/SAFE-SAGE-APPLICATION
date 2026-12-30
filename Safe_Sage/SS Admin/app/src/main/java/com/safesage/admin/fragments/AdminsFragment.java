package com.safesage.admin.fragments;

import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.admin.R;
import com.safesage.admin.base.ListFragment;
import com.safesage.admin.models.Row;

import java.util.ArrayList;
import java.util.List;

/** Read-only list of staff. Staff are added/removed only in the Firebase console (cannot be forged from an app). */
public class AdminsFragment extends ListFragment {
    @Override protected String title() { return "Staff"; }

    @Override
    protected void load() {
        FirebaseFirestore.getInstance().collection("admins").limit(100).get()
                .addOnSuccessListener(snap -> {
                    List<Row> rows = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        String role = "moderator".equals(d.getString("role")) ? "moderator" : "admin";
                        String email = d.getString("email");
                        rows.add(Row.item(email == null || email.isEmpty() ? d.getId() : email, "ID: " + d.getId())
                                .tag(role.toUpperCase(), "admin".equals(role) ? R.color.skeu_teal : R.color.skeu_amber));
                    }
                    show(rows, "No staff documents found.");
                })
                .addOnFailureListener(e -> fail("Could not load staff"));
    }
}
