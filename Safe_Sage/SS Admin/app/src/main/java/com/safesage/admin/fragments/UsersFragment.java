package com.safesage.admin.fragments;

import com.google.firebase.Timestamp;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.admin.R;
import com.safesage.admin.base.ListFragment;
import com.safesage.admin.models.Row;
import com.safesage.admin.repositories.AuditRepository;
import com.safesage.admin.utils.Dialogs;

import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** User management: view and search users, suspend / restore access. */
public class UsersFragment extends ListFragment {
    private static class U {
        DocumentSnapshot doc;
        Date seen = new Date(0);
    }

    private List<U> users = new ArrayList<>();
    private String filter = "";

    @Override protected String title() { return "Users"; }
    @Override protected boolean hasBack() { return false; }
    @Override protected String actionLabel() { return "Search"; }

    @Override
    protected void onAction() {
        Dialogs.form(requireContext(), "Search users", new String[]{"Email or name (empty = all)"},
                new int[]{Dialogs.TEXT}, "Search", v -> { filter = v[0].toLowerCase(Locale.ROOT); render(); });
    }

    @Override
    protected void load() {
        FirebaseFirestore.getInstance().collection("users").limit(300).get()
                .addOnSuccessListener(snap -> {
                    List<U> list = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        U u = new U();
                        u.doc = d;
                        Timestamp t = d.getTimestamp("lastSeen");
                        if (t != null) u.seen = t.toDate();
                        list.add(u);
                    }
                    Collections.sort(list, (a, b) -> b.seen.compareTo(a.seen));
                    users = list;
                    render();
                })
                .addOnFailureListener(e -> fail("Could not load users"));
    }

    private void render() {
        List<Row> rows = new ArrayList<>();
        for (final U u : users) {
            final DocumentSnapshot d = u.doc;
            final boolean suspended = Boolean.TRUE.equals(d.getBoolean("suspended"));
            final String email = String.valueOf(d.getString("email"));
            String name = d.getString("displayName");
            if (!filter.isEmpty() && !(email + " " + (name == null ? "" : name)).toLowerCase(Locale.ROOT).contains(filter)) continue;
            String seen = u.seen.getTime() > 0
                    ? DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(u.seen) : "never";
            rows.add(Row.item(email, (name == null ? "" : name + " \u00B7 ") + "last seen " + seen)
                    .tag(suspended ? "SUSPENDED" : "ACTIVE", suspended ? R.color.skeu_red : R.color.skeu_green)
                    .click(() -> Dialogs.confirm(requireContext(),
                            suspended ? "Restore access?" : "Suspend this user?", email,
                            suspended ? "Restore" : "Suspend", () ->
                            d.getReference().update("suspended", !suspended).addOnSuccessListener(x -> {
                                AuditRepository.log(suspended ? "user_restore" : "user_suspend", email);
                                reload();
                            }).addOnFailureListener(e -> toast("Failed (admin only)")))));
        }
        show(rows, filter.isEmpty() ? "No users yet." : "No user matches your search.");
    }
}
