package com.safesage.user.repositories;

import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import com.safesage.user.risk.RiskLevel;

/** Admin-controlled settings from appConfiguration/config. Defaults apply when the doc is missing. */
public final class AppConfig {
    private AppConfig() {}

    public static volatile boolean maintenance = false;
    public static volatile String maintenanceMessage = "SafeSage is under maintenance. Please try again soon.";
    /** Backend URLs published by an admin (tried before the built-in one). Always re-validated against the compiled allow-list. */
    public static volatile List<String> aiProxyUrls = Collections.emptyList();
    public static volatile boolean aiEnabled = true, coachEnabled = true, radarEnabled = true, familyEnabled = true;

    public static void load(Runnable done) {
        FirebaseFirestore.getInstance().collection("appConfiguration").document("config").get()
                .addOnSuccessListener(d -> { apply(d); done.run(); })
                .addOnFailureListener(e -> done.run());
    }

    private static void apply(DocumentSnapshot d) {
        if (d == null || !d.exists()) return;
        maintenance = flag(d, "maintenance", false);
        String m = d.getString("maintenanceMessage");
        if (m != null && !m.trim().isEmpty()) maintenanceMessage = m;
        aiEnabled = flag(d, "aiEnabled", true);
        Object urls = d.get("aiProxyUrls");
        List<String> list = new ArrayList<>();
        if (urls instanceof List) for (Object o : (List<?>) urls) if (o instanceof String) list.add((String) o);
        aiProxyUrls = list;
        coachEnabled = flag(d, "coachEnabled", true);
        radarEnabled = flag(d, "radarEnabled", true);
        familyEnabled = flag(d, "familyEnabled", true);
        Long a = d.getLong("thresholdMedium"), b = d.getLong("thresholdHigh"), c = d.getLong("thresholdCritical");
        if (a != null && b != null && c != null) RiskLevel.configure(a.intValue(), b.intValue(), c.intValue());
    }

    private static boolean flag(DocumentSnapshot d, String key, boolean def) {
        Boolean b = d.getBoolean(key);
        return b == null ? def : b;
    }
}
