package com.safesage.admin.fragments;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.firebase.firestore.AggregateSource;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.Query;
import com.safesage.admin.R;
import com.safesage.admin.base.BaseFragment;
import com.safesage.admin.ui.components.BarChartView;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class DashboardFragment extends BaseFragment {
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_dashboard, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Dashboard", false);
        count(db.collection("users"), v.findViewById(R.id.statUsers));
        count(db.collection("scamPatterns").whereEqualTo("active", true), v.findViewById(R.id.statPatterns));
        count(db.collection("communityReports").whereEqualTo("status", "pending"), v.findViewById(R.id.statPending));
        count(db.collection("communityReports").whereEqualTo("status", "verified"), v.findViewById(R.id.statVerified));
        count(db.collection("complaints").whereEqualTo("status", "open"), v.findViewById(R.id.statComplaints));
        count(db.collection("scanStats"), v.findViewById(R.id.statScans));

        final BarChartView chart = v.findViewById(R.id.chart);
        db.collection("scanStats").orderBy("createdAt", Query.Direction.DESCENDING).limit(300).get()
                .addOnSuccessListener(snap -> {
                    if (!isAdded()) return;
                    Map<String, Integer> cats = new LinkedHashMap<>();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        Long sc = d.getLong("score");
                        String c = d.getString("category");
                        if (c == null || sc == null || sc < 30) continue;
                        cats.put(c, cats.containsKey(c) ? cats.get(c) + 1 : 1);
                    }
                    List<Map.Entry<String, Integer>> sorted = new ArrayList<>(cats.entrySet());
                    java.util.Collections.sort(sorted, (x, y) -> y.getValue() - x.getValue());
                    List<String> labels = new ArrayList<>();
                    List<Integer> values = new ArrayList<>();
                    for (int k = 0; k < Math.min(6, sorted.size()); k++) {
                        labels.add(sorted.get(k).getKey());
                        values.add(sorted.get(k).getValue());
                    }
                    chart.setData(labels, values);
                });

        final TextView audit = v.findViewById(R.id.tvAudit);
        db.collection("adminAuditLogs").orderBy("createdAt", Query.Direction.DESCENDING).limit(8).get()
                .addOnSuccessListener(snap -> {
                    if (!isAdded()) return;
                    StringBuilder sb = new StringBuilder();
                    for (DocumentSnapshot d : snap.getDocuments()) {
                        if (sb.length() > 0) sb.append('\n');
                        sb.append("\u2022 ").append(d.getString("action")).append(" - ").append(d.getString("target"));
                    }
                    audit.setText(sb.length() == 0 ? "No actions yet" : sb.toString());
                })
                .addOnFailureListener(e -> { if (isAdded()) audit.setText("Could not load"); });
    }

    private void count(Query q, final TextView tv) {
        q.count().get(AggregateSource.SERVER)
                .addOnSuccessListener(s -> { if (isAdded()) tv.setText(String.valueOf(s.getCount())); })
                .addOnFailureListener(e -> { if (isAdded()) tv.setText("-"); });
    }
}
