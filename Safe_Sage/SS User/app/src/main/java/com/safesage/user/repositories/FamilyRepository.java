package com.safesage.user.repositories;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Family Guard Circle: guardians get a limited alert (category only, never message content). */
public final class FamilyRepository {
    private FamilyRepository() {}

    public interface Result {
        void ok(String message);
        void fail(String message);
    }

    public static void addGuardian(String emailRaw, Result cb) {
        FirebaseUser me = FirebaseAuth.getInstance().getCurrentUser();
        if (me == null) { cb.fail("Not signed in"); return; }
        String email = emailRaw.trim().toLowerCase(Locale.ROOT);
        if (!android.util.Patterns.EMAIL_ADDRESS.matcher(email).matches()) { cb.fail("Enter a valid email"); return; }
        if (email.equals(me.getEmail() == null ? "" : me.getEmail().toLowerCase(Locale.ROOT))) {
            cb.fail("You cannot add yourself"); return;
        }
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        db.collection("familyLinks").whereEqualTo("ownerUid", me.getUid()).get()
                .addOnSuccessListener(snap -> {
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        if (email.equals(d.getString("guardianEmail"))) { cb.fail("Already added"); return; }
                    }
                    if (snap.size() >= 8) { cb.fail("Guardian limit reached (8)"); return; }
                    Map<String, Object> m = new HashMap<>();
                    m.put("ownerUid", me.getUid());
                    m.put("ownerEmail", me.getEmail() == null ? "" : me.getEmail().toLowerCase(Locale.ROOT));
                    m.put("guardianEmail", email);
                    m.put("status", "pending");
                    m.put("createdAt", FieldValue.serverTimestamp());
                    db.collection("familyLinks").add(m)
                            .addOnSuccessListener(r -> cb.ok("Invitation sent. They must open SafeSage > Family Guard to accept."))
                            .addOnFailureListener(e -> cb.fail("Could not send invitation"));
                })
                .addOnFailureListener(e -> cb.fail("Could not reach server"));
    }

    public static void sendSos(String category, Result cb) {
        FirebaseUser me = FirebaseAuth.getInstance().getCurrentUser();
        if (me == null) { cb.fail("Not signed in"); return; }
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        db.collection("familyLinks").whereEqualTo("ownerUid", me.getUid()).get()
                .addOnSuccessListener(snap -> {
                    List<String> guardians = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        String g = d.getString("guardianUid");
                        if ("accepted".equals(d.getString("status")) && g != null) guardians.add(g);
                    }
                    if (guardians.isEmpty()) {
                        cb.fail("No accepted guardians yet. Add one in More > Family Guard.");
                        return;
                    }
                    Map<String, Object> m = new HashMap<>();
                    m.put("ownerUid", me.getUid());
                    m.put("ownerEmail", me.getEmail() == null ? "" : me.getEmail().toLowerCase(Locale.ROOT));
                    m.put("category", category);
                    m.put("guardianUids", guardians);
                    m.put("ackBy", new ArrayList<String>());
                    m.put("createdAt", FieldValue.serverTimestamp());
                    db.collection("emergencyAlerts").add(m)
                            .addOnSuccessListener(r -> cb.ok("Alert sent to " + guardians.size() + " guardian(s)"))
                            .addOnFailureListener(e -> cb.fail("Could not send alert"));
                })
                .addOnFailureListener(e -> cb.fail("Could not reach server"));
    }
}
