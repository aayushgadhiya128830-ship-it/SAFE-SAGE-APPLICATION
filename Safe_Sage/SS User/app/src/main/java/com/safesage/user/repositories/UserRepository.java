package com.safesage.user.repositories;

import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.SetOptions;

import java.util.HashMap;
import java.util.Map;

public final class UserRepository {
    private UserRepository() {}

    public interface SuspendedCallback { void onResult(boolean suspended); }

    public static void touch(FirebaseUser u) {
        Map<String, Object> m = new HashMap<>();
        m.put("email", u.getEmail() == null ? "" : u.getEmail().toLowerCase());
        m.put("lastSeen", FieldValue.serverTimestamp());
        FirebaseFirestore.getInstance().collection("users").document(u.getUid()).set(m, SetOptions.merge());
    }

    public static void checkSuspended(FirebaseUser u, SuspendedCallback cb) {
        FirebaseFirestore.getInstance().collection("users").document(u.getUid()).get()
                .addOnSuccessListener(d -> cb.onResult(Boolean.TRUE.equals(d.getBoolean("suspended"))))
                .addOnFailureListener(e -> cb.onResult(false));
    }
}
