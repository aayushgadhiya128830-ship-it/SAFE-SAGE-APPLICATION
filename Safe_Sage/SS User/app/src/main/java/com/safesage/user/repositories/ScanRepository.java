package com.safesage.user.repositories;

import com.google.android.gms.tasks.OnFailureListener;
import com.google.android.gms.tasks.OnSuccessListener;
import com.google.firebase.Timestamp;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.user.models.ScanRecord;
import com.safesage.user.risk.RiskResult;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class ScanRepository {
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    private String uid() {
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        return u == null ? null : u.getUid();
    }

    /** Stores only a short preview, never the full message. */
    public void save(String type, String preview, RiskResult r) {
        String uid = uid();
        if (uid == null) return;
        Map<String, Object> m = new HashMap<>();
        m.put("uid", uid);
        m.put("type", type);
        m.put("preview", preview.length() > 90 ? preview.substring(0, 90) : preview);
        m.put("score", r.score);
        m.put("level", r.level.name());
        m.put("category", r.category);
        m.put("source", r.source);
        m.put("persona", r.persona == null ? "" : r.persona);
        m.put("saved", false);
        List<String> ws = new ArrayList<>();
        for (String w : r.warnings) {
            if (ws.size() >= 5) break;
            ws.add(w.length() > 120 ? w.substring(0, 120) : w);
        }
        m.put("warnings", ws);
        m.put("scanId", r.scanId);
        m.put("verdict", r.verdict.name());
        m.put("confidence", r.confidence);
        m.put("status", r.status);
        m.put("engine", r.engine);
        m.put("startedAt", r.startedAt);
        m.put("finishedAt", r.finishedAt);
        List<String> ev = new ArrayList<>();
        for (RiskResult.Evidence e : r.evidence) {
            if (ev.size() >= 6) break;
            String t = e.source + ": " + e.text;
            ev.add(t.length() > 140 ? t.substring(0, 140) : t);
        }
        m.put("evidence", ev);
        m.put("createdAt", FieldValue.serverTimestamp());
        db.collection("scanResults").add(m);
    }

    /** Anonymous event (no user id, no content) used for admin analytics. */
    public void saveStat(String type, RiskResult r) {
        Map<String, Object> m = new HashMap<>();
        m.put("type", type);
        m.put("category", r.category.length() > 60 ? r.category.substring(0, 60) : r.category);
        m.put("level", r.level.name());
        m.put("source", r.source);
        m.put("score", r.score);
        m.put("verdict", r.verdict.name());
        m.put("status", r.status);
        m.put("kind", r.kind);
        m.put("day", new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date()));
        m.put("createdAt", FieldValue.serverTimestamp());
        db.collection("scanStats").add(m);
    }

    public void loadHistory(OnSuccessListener<List<ScanRecord>> ok, OnFailureListener fail) {
        String uid = uid();
        if (uid == null) { fail.onFailure(new Exception("no user")); return; }
        db.collection("scanResults").whereEqualTo("uid", uid).limit(200).get()
                .addOnSuccessListener(snap -> {
                    List<ScanRecord> out = new ArrayList<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        ScanRecord s = new ScanRecord();
                        s.id = d.getId();
                        s.type = d.getString("type");
                        s.preview = d.getString("preview");
                        s.level = d.getString("level");
                        s.category = d.getString("category");
                        s.persona = d.getString("persona");
                        s.scanId = d.getString("scanId");
                        s.verdict = d.getString("verdict");
                        s.confidence = d.getString("confidence");
                        s.status = d.getString("status");
                        Object evs = d.get("evidence");
                        if (evs instanceof List) {
                            for (Object o : (List<?>) evs) if (o instanceof String) s.evidence.add((String) o);
                        }
                        s.saved = Boolean.TRUE.equals(d.getBoolean("saved"));
                        Object ws = d.get("warnings");
                        if (ws instanceof List) {
                            for (Object o : (List<?>) ws) if (o instanceof String) s.warnings.add((String) o);
                        }
                        Long sc = d.getLong("score");
                        s.score = sc == null ? 0 : sc.intValue();
                        Timestamp t = d.getTimestamp("createdAt");
                        if (t != null) s.createdAt = t.toDate();
                        out.add(s);
                    }
                    Collections.sort(out, (a, b) -> b.createdAt.compareTo(a.createdAt));
                    ok.onSuccess(out);
                })
                .addOnFailureListener(fail);
    }

    public void setSaved(String id, boolean saved, Runnable done) {
        db.collection("scanResults").document(id).update("saved", saved).addOnCompleteListener(t -> done.run());
    }

    public void deleteOne(String id, Runnable done) {
        db.collection("scanResults").document(id).delete().addOnCompleteListener(t -> done.run());
    }

    public void deleteAll(Runnable done) {
        String uid = uid();
        if (uid == null) { done.run(); return; }
        DataCleaner.deleteWhere("scanResults", "uid", uid, done);
    }

    /** type: url | phone | upi | qr | text */
    public void report(String type, String value, String note, OnSuccessListener<Void> ok, OnFailureListener fail) {
        String uid = uid();
        if (uid == null) { fail.onFailure(new Exception("no user")); return; }
        Map<String, Object> m = new HashMap<>();
        m.put("uid", uid);
        m.put("type", type);
        m.put("value", value.length() > 300 ? value.substring(0, 300) : value);
        if (note != null && !note.isEmpty()) m.put("note", note.length() > 300 ? note.substring(0, 300) : note);
        m.put("status", "pending");
        m.put("createdAt", FieldValue.serverTimestamp());
        db.collection("communityReports").add(m)
                .addOnSuccessListener(r -> ok.onSuccess(null))
                .addOnFailureListener(fail);
    }
}
