package com.safesage.user.repositories;

import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.WriteBatch;

/** Deletes every document in a collection where field == value (used for privacy deletion). */
public final class DataCleaner {
    private DataCleaner() {}

    public static void deleteWhere(String collection, String field, String value, Runnable done) {
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        db.collection(collection).whereEqualTo(field, value).limit(100).get()
                .addOnSuccessListener(snap -> {
                    if (snap.isEmpty()) { done.run(); return; }
                    WriteBatch b = db.batch();
                    for (DocumentSnapshot d : snap.getDocuments()) b.delete(d.getReference());
                    b.commit().addOnCompleteListener(t -> {
                        if (t.isSuccessful()) deleteWhere(collection, field, value, done);
                        else done.run();
                    });
                })
                .addOnFailureListener(e -> done.run());
    }

    /** Detaches the user's identity from documents that must stay (verified community reports help everyone). */
    public static void anonymiseWhere(String collection, String field, String value, String replacement, Runnable done) {
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        db.collection(collection).whereEqualTo(field, value).limit(100).get()
                .addOnSuccessListener(snap -> {
                    if (snap.isEmpty()) { done.run(); return; }
                    WriteBatch b = db.batch();
                    for (DocumentSnapshot d : snap.getDocuments()) b.update(d.getReference(), java.util.Collections.<String, Object>singletonMap(field, replacement));
                    b.commit().addOnCompleteListener(t -> {
                        if (t.isSuccessful()) anonymiseWhere(collection, field, value, replacement, done);
                        else done.run();
                    });
                })
                .addOnFailureListener(e -> done.run());
    }

    /**
     * Removes everything this app stores for the user (not the Auth account itself):
     * private history, quiz and incident records, family links (as owner AND as guardian), SOS alerts and complaints are deleted;
     * community reports are anonymised (uid replaced by "deleted") because verified reports protect other people.
     */
    public static void deleteAllFor(String uid, String emailLower, Runnable done) {
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        deleteWhere("scanResults", "uid", uid, () ->
        deleteWhere("quizResults", "uid", uid, () ->
        deleteWhere("familyLinks", "ownerUid", uid, () ->
        deleteWhere("familyLinks", "guardianEmail", emailLower, () ->
        deleteWhere("emergencyAlerts", "ownerUid", uid, () ->
        deleteWhere("incidents", "uid", uid, () ->
        deleteWhere("complaints", "uid", uid, () ->
        anonymiseWhere("communityReports", "uid", uid, "deleted", () ->
        db.collection("userStatistics").document(uid).delete().addOnCompleteListener(a ->
        db.collection("users").document(uid).delete().addOnCompleteListener(b -> done.run())
        )))))))));
    }
}
