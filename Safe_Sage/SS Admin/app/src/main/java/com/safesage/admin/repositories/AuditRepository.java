package com.safesage.admin.repositories;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;

import java.util.HashMap;
import java.util.Map;

public final class AuditRepository {
    private AuditRepository() {}

    public static void log(String action, String target) {
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) return;
        String t = target == null ? "" : target;
        Map<String, Object> m = new HashMap<>();
        m.put("uid", u.getUid());
        m.put("email", u.getEmail() == null ? "" : u.getEmail());
        m.put("action", action);
        m.put("target", t.length() > 120 ? t.substring(0, 120) : t);
        m.put("createdAt", FieldValue.serverTimestamp());
        FirebaseFirestore.getInstance().collection("adminAuditLogs").add(m);
    }
}
