package com.safesage.user.fragments;

import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.safesage.user.R;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.models.ScanRecord;
import com.safesage.user.repositories.ScanRepository;
import com.safesage.user.ui.components.BarChartView;
import com.safesage.user.ui.components.StateView;
import com.safesage.user.utils.UiUtil;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Personal Fraud Exposure Report built from the user's own scan history. */
public class FraudReportFragment extends BaseFragment {
    private StateView state;
    private View content;
    private String csv = "";

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_fraud_report, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Fraud Report", true);
        state = v.findViewById(R.id.state);
        content = v.findViewById(R.id.content);
        v.findViewById(R.id.btnShare).setOnClickListener(x -> {
            Intent s = new Intent(Intent.ACTION_SEND);
            s.setType("text/plain");
            s.putExtra(Intent.EXTRA_TEXT, csv);
            startActivity(Intent.createChooser(s, "Share report"));
        });
        load(v);
    }

    private void load(final View v) {
        state.showLoading();
        content.setVisibility(View.GONE);
        new ScanRepository().loadHistory(list -> {
            if (!isAdded()) return;
            if (list.isEmpty()) { state.showEmpty("No scans yet - your report appears after your first check."); return; }
            fill(v, list);
        }, e -> {
            if (isAdded()) state.showError("Could not build the report", () -> load(v));
        });
    }

    private void fill(View v, List<ScanRecord> list) {
        int total = list.size(), risky = 0, sum = 0;
        Map<String, Integer> cats = new LinkedHashMap<>();
        StringBuilder sb = new StringBuilder("date,type,category,level,score\n");
        for (ScanRecord r : list) {
            sum += r.score;
            if (r.score >= 60) risky++;
            String c = r.category == null ? "Other" : r.category;
            if (r.score >= 30) cats.put(c, cats.containsKey(c) ? cats.get(c) + 1 : 1);
            sb.append(UiUtil.when(r.createdAt)).append(',').append(r.type).append(',')
              .append(c.replace(',', ' ')).append(',').append(r.level).append(',').append(r.score).append('\n');
        }
        csv = sb.toString();
        ((TextView) v.findViewById(R.id.tvTotal)).setText(String.valueOf(total));
        ((TextView) v.findViewById(R.id.tvRisky)).setText(String.valueOf(risky));
        ((TextView) v.findViewById(R.id.tvAvg)).setText(String.valueOf(sum / total));

        List<Map.Entry<String, Integer>> sorted = new ArrayList<>(cats.entrySet());
        java.util.Collections.sort(sorted, (a, b) -> b.getValue() - a.getValue());
        List<String> labels = new ArrayList<>();
        List<Integer> values = new ArrayList<>();
        for (int i = 0; i < Math.min(6, sorted.size()); i++) {
            labels.add(sorted.get(i).getKey());
            values.add(sorted.get(i).getValue());
        }
        ((BarChartView) v.findViewById(R.id.chart)).setData(labels, values);

        String insight;
        if (sorted.isEmpty()) insight = "Great news: none of your checks looked risky. Keep verifying anything unexpected.";
        else insight = "Most frequent threat: " + sorted.get(0).getKey() + " (" + sorted.get(0).getValue()
                + "). " + (risky * 100 / total) + "% of your checks were high risk. Complete Scam Academy to sharpen your instincts.";
        ((TextView) v.findViewById(R.id.tvInsight)).setText(insight);

        state.hide();
        content.setVisibility(View.VISIBLE);
    }
}
