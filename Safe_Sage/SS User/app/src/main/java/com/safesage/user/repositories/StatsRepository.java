package com.safesage.user.repositories;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.SetOptions;

import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

public class StatsRepository {
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    public interface StatsCallback { void onStats(long xp, long streak, long quizzes); }

    private String uid() {
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        return u == null ? null : u.getUid();
    }

    private static long num(DocumentSnapshot d, String k) {
        Long v = d.getLong(k);
        return v == null ? 0 : v;
    }

    public void loadStats(StatsCallback cb) {
        String uid = uid();
        if (uid == null) { cb.onStats(0, 0, 0); return; }
        db.collection("userStatistics").document(uid).get()
                .addOnSuccessListener(d -> cb.onStats(num(d, "xp"), num(d, "streak"), num(d, "quizzes")))
                .addOnFailureListener(e -> cb.onStats(0, 0, 0));
    }

    public static String badgeFor(long xp) {
        if (xp >= 300) return "SafeSage Guardian";
        if (xp >= 150) return "Fraud Fighter";
        if (xp >= 50) return "Scam Spotter";
        return "Beginner";
    }

    public static int safetyScore(long xp) { return (int) Math.min(100, 30 + xp / 4); }

    public void addQuizResult(int correct, int total, StatsCallback after) {
        String uid = uid();
        if (uid == null) return;
        int xp = correct * 10;
        Map<String, Object> q = new HashMap<>();
        q.put("uid", uid); q.put("correct", correct); q.put("total", total);
        q.put("xp", xp); q.put("createdAt", FieldValue.serverTimestamp());
        db.collection("quizResults").add(q);

        db.collection("userStatistics").document(uid).get().addOnCompleteListener(t -> {
            long streak = 1;
            String today = day(0);
            if (t.isSuccessful() && t.getResult() != null && t.getResult().exists()) {
                DocumentSnapshot d = t.getResult();
                String last = d.getString("lastDay");
                long old = num(d, "streak");
                if (today.equals(last)) streak = Math.max(1, old);
                else if (day(-1).equals(last)) streak = old + 1;
            }
            Map<String, Object> s = new HashMap<>();
            s.put("xp", FieldValue.increment(xp));
            s.put("quizzes", FieldValue.increment(1));
            s.put("streak", streak);
            s.put("lastDay", today);
            db.collection("userStatistics").document(uid).set(s, SetOptions.merge())
                    .addOnCompleteListener(x -> { if (after != null) loadStats(after); });
        });
    }

    private static String day(int offset) {
        Calendar c = Calendar.getInstance();
        c.add(Calendar.DAY_OF_YEAR, offset);
        return new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date(c.getTimeInMillis()));
    }
}
