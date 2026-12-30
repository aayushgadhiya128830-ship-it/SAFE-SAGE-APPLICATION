package com.safesage.user.repositories;

import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.user.risk.RiskEngine;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Pulls admin-approved threat entries into the local RiskEngine. */
public final class PatternSync {
    private PatternSync() {}

    public static void sync() {
        FirebaseFirestore.getInstance().collection("scamPatterns")
                .whereEqualTo("active", true).limit(500).get()
                .addOnSuccessListener(snap -> {
                    List<String[]> list = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        String v = d.getString("value");
                        Long sev = d.getLong("severity");
                        if (v == null) continue;
                        String sevText = String.valueOf(sev == null ? 40 : sev);
                        String lower = v.toLowerCase(Locale.ROOT).trim();
                        list.add(new String[]{lower, sevText});
                        if (lower.matches("[+0-9 ()\\-]{7,20}")) {
                            String digits = lower.replaceAll("[^0-9]", "");
                            if (digits.length() > 10) digits = digits.substring(digits.length() - 10);
                            if (digits.length() >= 7) list.add(new String[]{digits, sevText});
                        }
                    }
                    RiskEngine.setRemotePatterns(list);
                });
    }
}
