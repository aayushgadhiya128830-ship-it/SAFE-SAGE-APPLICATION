package com.safesage.admin.fragments;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.WriteBatch;
import com.safesage.admin.R;
import com.safesage.admin.base.ListFragment;
import com.safesage.admin.models.Row;
import com.safesage.admin.repositories.AuditRepository;
import com.safesage.admin.repositories.Session;
import com.safesage.admin.utils.Dialogs;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Community report moderation. Verified link/UPI/phone/QR reports also become threat entries (admins). */
public class ReportsFragment extends ListFragment {
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    @Override protected String title() { return "Reports"; }
    @Override protected boolean hasBack() { return false; }

    @Override
    protected void load() {
        db.collection("communityReports").whereEqualTo("status", "pending").limit(100).get()
                .addOnSuccessListener(snap -> {
                    List<Row> rows = new ArrayList<>();
                    for (final DocumentSnapshot d : snap.getDocuments()) {
                        final String value = String.valueOf(d.getString("value"));
                        final String type = String.valueOf(d.getString("type"));
                        String note = d.getString("note");
                        rows.add(Row.item(value, "Reported " + type + (note == null || note.isEmpty() ? "" : " \u00B7 " + note))
                                .tag("PENDING", R.color.skeu_amber)
                                .click(() -> Dialogs.choose(requireContext(), "Moderate report",
                                        new String[]{"Verify as scam", "Reject (not a scam / spam)"}, which -> {
                                            if (which == 0) verify(d, type, value); else reject(d, value);
                                        })));
                    }
                    show(rows, "No pending reports. Nice and quiet.");
                })
                .addOnFailureListener(e -> fail("Could not load reports"));
    }

    private void verify(DocumentSnapshot d, String type, String value) {
        String uid = FirebaseAuth.getInstance().getUid();
        WriteBatch b = db.batch();
        Map<String, Object> upd = new HashMap<>();
        upd.put("status", "verified");
        upd.put("reviewedBy", uid);
        upd.put("reviewedAt", FieldValue.serverTimestamp());
        b.update(d.getReference(), upd);
        if (Session.isAdmin() && !"text".equals(type) && value.length() >= 4) {
            Map<String, Object> p = new HashMap<>();
            p.put("type", "phone".equals(type) || "upi".equals(type) ? type : "url");
            p.put("value", value.toLowerCase(Locale.ROOT));
            p.put("category", "Community verified");
            p.put("severity", 40);
            p.put("active", true);
            p.put("createdBy", uid);
            p.put("createdAt", FieldValue.serverTimestamp());
            b.set(db.collection("scamPatterns").document(), p);
        }
        b.commit().addOnSuccessListener(x -> {
            AuditRepository.log("report_verify", value);
            toast("Verified");
            reload();
        }).addOnFailureListener(e -> toast("Failed (permission)"));
    }

    private void reject(DocumentSnapshot d, String value) {
        Map<String, Object> upd = new HashMap<>();
        upd.put("status", "rejected");
        upd.put("reviewedBy", FirebaseAuth.getInstance().getUid());
        upd.put("reviewedAt", FieldValue.serverTimestamp());
        d.getReference().update(upd).addOnSuccessListener(x -> {
            AuditRepository.log("report_reject", value);
            reload();
        }).addOnFailureListener(e -> toast("Failed (permission)"));
    }
}
