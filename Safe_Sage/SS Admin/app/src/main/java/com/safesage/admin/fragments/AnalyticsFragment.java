package com.safesage.admin.fragments;

import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.android.gms.tasks.Tasks;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.Query;
import com.google.firebase.firestore.QuerySnapshot;
import com.safesage.admin.R;
import com.safesage.admin.base.BaseFragment;
import com.safesage.admin.ui.components.BarChartView;
import com.safesage.admin.ui.components.StateView;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Aggregate analytics + AI request / error monitoring (anonymous events only). */
public class AnalyticsFragment extends BaseFragment {
    private StateView state;
    private View content;
    private String summary = "";

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_analytics, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Analytics", true);
        state = v.findViewById(R.id.state);
        content = v.findViewById(R.id.content);
        v.findViewById(R.id.btnShare).setOnClickListener(x -> {
            Intent s = new Intent(Intent.ACTION_SEND);
            s.setType("text/plain");
            s.putExtra(Intent.EXTRA_TEXT, summary);
            startActivity(Intent.createChooser(s, "Share summary"));
        });
        load(v);
    }

    private void load(final View v) {
        state.showLoading();
        content.setVisibility(View.GONE);
        FirebaseFirestore db = FirebaseFirestore.getInstance();
        Tasks.whenAllSuccess(
                db.collection("scanStats").orderBy("createdAt", Query.Direction.DESCENDING).limit(500).get(),
                db.collection("aiEvents").orderBy("createdAt", Query.Direction.DESCENDING).limit(500).get())
                .addOnSuccessListener(results -> {
                    if (!isAdded()) return;
                    fill(v, (QuerySnapshot) results.get(0), (QuerySnapshot) results.get(1));
                })
                .addOnFailureListener(e -> { if (isAdded()) state.showError("Could not load analytics", () -> load(v)); });
    }

    private void fill(View v, QuerySnapshot scans, QuerySnapshot ai) {
        int total = scans.size(), withAi = 0;
        Map<String, Integer> cats = new LinkedHashMap<>();
        Map<String, Integer> levels = new LinkedHashMap<>();
        levels.put("LOW", 0); levels.put("MEDIUM", 0); levels.put("HIGH", 0); levels.put("CRITICAL", 0);

        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        SimpleDateFormat label = new SimpleDateFormat("dd MMM", Locale.US);
        Map<String, Integer> days = new LinkedHashMap<>();
        Map<String, String> dayLabels = new LinkedHashMap<>();
        Calendar cal = Calendar.getInstance();
        cal.add(Calendar.DAY_OF_YEAR, -6);
        for (int i = 0; i < 7; i++) {
            Date dt = cal.getTime();
            days.put(f.format(dt), 0);
            dayLabels.put(f.format(dt), label.format(dt));
            cal.add(Calendar.DAY_OF_YEAR, 1);
        }

        Map<String, Integer> verdicts = new LinkedHashMap<>();
        int partial = 0, labelled = 0;
        for (DocumentSnapshot d : scans.getDocuments()) {
            String vd = d.getString("verdict");
            if (vd != null) { labelled++; verdicts.put(vd, verdicts.containsKey(vd) ? verdicts.get(vd) + 1 : 1); }
            if ("PARTIAL".equals(d.getString("status")) || "FAILED".equals(d.getString("status"))) partial++;
            String src = d.getString("source");
            if (src != null && src.contains("ai")) withAi++;
            String lv = d.getString("level");
            if (lv != null && levels.containsKey(lv)) levels.put(lv, levels.get(lv) + 1);
            Long sc = d.getLong("score");
            String c = d.getString("category");
            if (c != null && sc != null && sc >= 30) cats.put(c, cats.containsKey(c) ? cats.get(c) + 1 : 1);
            String day = d.getString("day");
            if (day != null && days.containsKey(day)) days.put(day, days.get(day) + 1);
        }

        int req = ai.size(), fail = 0;
        Map<String, Integer> errors = new LinkedHashMap<>();
        for (DocumentSnapshot d : ai.getDocuments()) {
            if (!Boolean.TRUE.equals(d.getBoolean("ok"))) {
                fail++;
                String e = d.getString("error") == null ? "unknown" : d.getString("error");
                errors.put(e, errors.containsKey(e) ? errors.get(e) + 1 : 1);
            }
        }

        ((TextView) v.findViewById(R.id.aScans)).setText(String.valueOf(total));
        ((TextView) v.findViewById(R.id.aAiShare)).setText(total == 0 ? "0%" : (withAi * 100 / total) + "%");
        ((TextView) v.findViewById(R.id.aAiReq)).setText(String.valueOf(req));
        ((TextView) v.findViewById(R.id.aAiFail)).setText(String.valueOf(fail));
        StringBuilder eb = new StringBuilder();
        for (Map.Entry<String, Integer> e : errors.entrySet())
            eb.append(eb.length() > 0 ? "\n" : "AI errors:\n").append("\u2022 ").append(e.getKey()).append(": ").append(e.getValue());
        StringBuilder vb = new StringBuilder("Verdicts (scans with the new engine): ");
        if (verdicts.isEmpty()) vb.append("none yet");
        for (Map.Entry<String, Integer> e : verdicts.entrySet()) vb.append(e.getKey().toLowerCase(Locale.ROOT).replace('_', ' ')).append(" ").append(e.getValue()).append("  ");
        vb.append("\nPartial / failed scans (a check or data source was unavailable): ").append(partial)
                .append(labelled == 0 ? "" : " (" + (partial * 100 / labelled) + "% of labelled scans)");
        ((TextView) v.findViewById(R.id.tvVerdicts)).setText(vb.toString());
        ((TextView) v.findViewById(R.id.tvAiErrors)).setText(eb.length() == 0 ? "No AI errors recorded." : eb.toString());

        ((BarChartView) v.findViewById(R.id.chartLevels)).setData(new ArrayList<>(levels.keySet()), new ArrayList<>(levels.values()));
        List<String> dl = new ArrayList<>(dayLabels.values());
        ((BarChartView) v.findViewById(R.id.chartDays)).setData(dl, new ArrayList<>(days.values()));

        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(cats.entrySet());
        java.util.Collections.sort(sorted, (x, y) -> y.getValue() - x.getValue());
        List<String> cl = new ArrayList<>();
        List<Integer> cv = new ArrayList<>();
        for (int i = 0; i < Math.min(6, sorted.size()); i++) { cl.add(sorted.get(i).getKey()); cv.add(sorted.get(i).getValue()); }
        ((BarChartView) v.findViewById(R.id.chartCats)).setData(cl, cv);

        StringBuilder sm = new StringBuilder("SafeSage analytics (anonymous)\n");
        sm.append("Scans analysed: ").append(total).append("\n");
        sm.append("Scans using AI: ").append(total == 0 ? 0 : withAi * 100 / total).append("%\n");
        sm.append("AI requests: ").append(req).append(", failures: ").append(fail).append("\n");
        sm.append(vb.toString().replace("\n", " ")).append("\n");
        sm.append("Risk levels: ").append(levels.toString()).append("\n");
        sm.append("Top categories: ");
        for (int i = 0; i < cl.size(); i++) sm.append(i > 0 ? ", " : "").append(cl.get(i)).append(" (").append(cv.get(i)).append(")");
        summary = sm.toString();

        state.hide();
        content.setVisibility(View.VISIBLE);
    }
}
