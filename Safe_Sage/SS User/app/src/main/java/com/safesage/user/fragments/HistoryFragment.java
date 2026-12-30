package com.safesage.user.fragments;

import android.content.Intent;

import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.models.ScanRecord;
import com.safesage.user.repositories.ScanRepository;
import com.safesage.user.risk.RiskEngine;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.UiUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Scan history with search, saved (bookmarked) results, details, share and delete. */
public class HistoryFragment extends ListFragment {
    private final ScanRepository repo = new ScanRepository();
    private List<ScanRecord> all = new ArrayList<>();
    private String filter = "";
    private boolean savedOnly = false;

    @Override protected String title() { return "History"; }
    @Override protected String actionLabel() { return "Filter"; }

    @Override
    protected void onAction() {
        Dialogs.choose(requireContext(), "Filter history",
                new String[]{"Search by word...", savedOnly ? "Show all scans" : "Show saved only", "Clear search"}, which -> {
                    if (which == 0) {
                        Dialogs.form(requireContext(), "Search history", new String[]{"Word, category or level"},
                                new int[]{Dialogs.TEXT}, "Search", v -> { filter = v[0].toLowerCase(Locale.ROOT); render(); });
                    } else if (which == 1) {
                        savedOnly = !savedOnly;
                        render();
                    } else {
                        filter = "";
                        savedOnly = false;
                        render();
                    }
                });
    }

    @Override
    protected void load() {
        repo.loadHistory(list -> { all = list; render(); }, e -> fail("Could not load history"));
    }

    private void render() {
        List<Row> rows = new ArrayList<>();
        for (final ScanRecord r : all) {
            if (savedOnly && !r.saved) continue;
            String hay = ((r.preview == null ? "" : r.preview) + " " + r.category + " " + r.level + " " + r.type)
                    .toLowerCase(Locale.ROOT);
            if (!filter.isEmpty() && !hay.contains(filter)) continue;
            RiskLevel lv = RiskLevel.parse(r.level);
            rows.add(Row.item((r.saved ? "\u2605 " : "") + (r.preview == null ? "(no preview)" : r.preview),
                    r.type + " \u00B7 " + r.category + " \u00B7 " + UiUtil.when(r.createdAt))
                    .tag(verdictLabel(r, lv), verdictColor(r, lv))
                    .click(() -> options(r)));
        }
        show(rows, savedOnly ? "No saved results yet. Tap a scan and choose Save."
                : filter.isEmpty() ? "No scans yet. Check a message, link or QR first." : "Nothing matches your search.");
    }

    private void options(final ScanRecord r) {
        Dialogs.choose(requireContext(), "Scan options",
                new String[]{"View details", r.saved ? "Remove from saved" : "Save this result", "Share", "Delete"}, which -> {
                    if (which == 0) details(r);
                    else if (which == 1) repo.setSaved(r.id, !r.saved, () -> { r.saved = !r.saved; if (isAdded()) render(); });
                    else if (which == 2) share(r);
                    else Dialogs.confirm(requireContext(), "Delete this scan?", "This removes it from your history.",
                            "Delete", () -> repo.deleteOne(r.id, () -> { all.remove(r); if (isAdded()) render(); }));
                });
    }

    private static RiskResult.Verdict verdictOf(ScanRecord r) {
        try { return r.verdict == null ? null : RiskResult.Verdict.valueOf(r.verdict); } catch (Exception e) { return null; }
    }

    private static String verdictLabel(ScanRecord r, RiskLevel lv) {
        RiskResult.Verdict v = verdictOf(r);
        return v == null ? lv.label() : v.label;
    }

    private static int verdictColor(ScanRecord r, RiskLevel lv) {
        RiskResult.Verdict v = verdictOf(r);
        return v == null ? UiUtil.levelColor(lv) : UiUtil.verdictColor(v, lv);
    }

    private String summary(ScanRecord r) {
        StringBuilder sb = new StringBuilder();
        sb.append("Verdict: ").append(verdictLabel(r, RiskLevel.parse(r.level))).append(" (score ").append(r.score).append("/100");
        if (r.confidence != null) sb.append(", confidence ").append(r.confidence);
        sb.append(")\n");
        if (r.status != null) sb.append("Scan status: ").append(r.status).append("\n");
        if (r.scanId != null) sb.append("Scan ID: ").append(r.scanId).append("\n");
        sb.append("Category: ").append(r.category).append("\n");
        if (r.persona != null && !r.persona.isEmpty()) sb.append("Looks like: ").append(r.persona).append("\n");
        sb.append("Checked: ").append(UiUtil.when(r.createdAt)).append(" (").append(r.type).append(")\n");
        if (!r.evidence.isEmpty()) sb.append("\nEvidence\n").append(RiskEngine.bullets(r.evidence)).append("\n");
        else if (!r.warnings.isEmpty()) sb.append("\nWarning signs\n").append(RiskEngine.bullets(r.warnings)).append("\n");
        return sb.toString();
    }

    private void details(ScanRecord r) {
        Dialogs.message(requireContext(), r.preview == null ? "Scan details" : r.preview, summary(r)
                + "\nSafeSage gives advisory analysis only.");
    }

    private void share(ScanRecord r) {
        Intent s = new Intent(Intent.ACTION_SEND);
        s.setType("text/plain");
        s.putExtra(Intent.EXTRA_TEXT, "SafeSage check\n" + summary(r) + "\nHelp: 1930 | cybercrime.gov.in");
        startActivity(Intent.createChooser(s, "Share result"));
    }
}
