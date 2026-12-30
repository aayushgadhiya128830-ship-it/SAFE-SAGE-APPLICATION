package com.safesage.user.fragments;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.mlkit.vision.common.InputImage;
import com.google.mlkit.vision.text.TextRecognition;
import com.google.mlkit.vision.text.TextRecognizer;
import com.google.mlkit.vision.text.latin.TextRecognizerOptions;
import com.journeyapps.barcodescanner.ScanContract;
import com.journeyapps.barcodescanner.ScanOptions;
import com.safesage.user.R;
import com.safesage.user.activities.MainActivity;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.network.AiClient;
import com.safesage.user.utils.Consent;
import com.safesage.user.utils.ConsentDialogs;
import com.safesage.user.repositories.AppConfig;
import com.safesage.user.repositories.ScanRepository;
import com.safesage.user.risk.LinkIntel;
import com.safesage.user.risk.RiskEngine;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;
import com.safesage.user.ui.components.RiskScoreView;
import com.safesage.user.ui.components.SkeuomorphicButton;
import com.safesage.user.ui.components.ThreatBadge;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.Prefs;
import com.safesage.user.utils.ShareInbox;
import com.safesage.user.utils.UiUtil;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.Locale;

/** Unified scanner: message, link, QR, screenshot (on-device OCR), job offers, phone numbers and UPI IDs. */
public class ScanFragment extends BaseFragment {
    public static final int MODE_TEXT = 0, MODE_URL = 1, MODE_QR = 2, MODE_SHOT = 3, MODE_OFFER = 4, MODE_ID = 5;
    private static final String[] TYPES = {"text", "url", "qr", "screenshot", "offer", "identifier"};
    private static final String[] AI_TYPES = {"text", "url", "qr", "text", "offer", "text"};
    private static final String[] HINTS = {
        "Paste the suspicious message (SMS, WhatsApp, email)",
        "Paste the link (https://...)",
        "Scan a QR code or paste its content",
        "Pick a screenshot - text is read on your phone",
        "Paste the job / investment offer text",
        "Enter a phone number or a UPI ID (name@bank)"};

    private int mode = MODE_TEXT;
    private TextView[] chips;
    private TextView tvStatus, tvCategory, tvPersona, tvWarnings, tvActions, tvExplain, tvVerdict, tvChecks, tvMeta;
    private SkeuomorphicButton btnDeep;
    private static final ExecutorService NET = Executors.newSingleThreadExecutor();
    private EditText etInput;
    private SwitchMaterial swAi;
    private SkeuomorphicButton btnAnalyze, btnReport, btnShareResult;
    private View resultCard;
    private RiskScoreView gauge;
    private ThreatBadge badge;
    private String currentInput = "";
    private RiskResult lastResult;
    private final ScanRepository repo = new ScanRepository();

    private final ActivityResultLauncher<ScanOptions> qrLauncher =
            registerForActivityResult(new ScanContract(), res -> {
                if (res != null && res.getContents() != null && etInput != null) {
                    etInput.setText(res.getContents());
                    runAnalysis();
                }
            });

    private final ActivityResultLauncher<String> picker =
            registerForActivityResult(new ActivityResultContracts.GetContent(), uri -> {
                if (uri != null) ocr(uri);
            });

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_scan, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Threat Scanner", false);
        chips = new TextView[]{v.findViewById(R.id.chipText), v.findViewById(R.id.chipUrl),
                v.findViewById(R.id.chipQr), v.findViewById(R.id.chipShot), v.findViewById(R.id.chipOffer),
                v.findViewById(R.id.chipId)};
        etInput = v.findViewById(R.id.etInput);
        swAi = v.findViewById(R.id.swAi);
        btnAnalyze = v.findViewById(R.id.btnAnalyze);
        btnReport = v.findViewById(R.id.btnReport);
        btnShareResult = v.findViewById(R.id.btnShareResult);
        resultCard = v.findViewById(R.id.resultCard);
        gauge = v.findViewById(R.id.gauge);
        badge = v.findViewById(R.id.badge);
        tvStatus = v.findViewById(R.id.tvStatus);
        tvCategory = v.findViewById(R.id.tvCategory);
        tvPersona = v.findViewById(R.id.tvPersona);
        tvWarnings = v.findViewById(R.id.tvWarnings);
        tvActions = v.findViewById(R.id.tvActions);
        tvExplain = v.findViewById(R.id.tvExplain);
        tvVerdict = v.findViewById(R.id.tvVerdict);
        tvChecks = v.findViewById(R.id.tvChecks);
        tvMeta = v.findViewById(R.id.tvMeta);
        btnDeep = v.findViewById(R.id.btnDeep);
        btnDeep.setOnClickListener(x -> onDeep());

        for (int i = 0; i < chips.length; i++) {
            final int m = i;
            chips[i].setOnClickListener(x -> setMode(m));
        }
        swAi.setVisibility(AppConfig.aiEnabled && AiClient.isConfigured(requireContext()) ? View.VISIBLE : View.GONE);
        swAi.setOnCheckedChangeListener((x, on) -> {
            if (on && !Consent.online(requireContext())) {
                x.setChecked(false);                               // stays off until the user reads and agrees
                ConsentDialogs.askOnline(requireContext(), () -> swAi.setChecked(true));
            }
        });
        btnAnalyze.setOnClickListener(x -> onPrimary());
        btnReport.setOnClickListener(x -> confirmReport());
        btnShareResult.setOnClickListener(x -> shareResult());
        v.findViewById(R.id.btnPaste).setOnClickListener(x -> paste());
        setMode(MODE_TEXT);
    }

    @Override
    public void onResume() {
        super.onResume();
        int m = ((MainActivity) requireActivity()).consumeMode();
        if (m >= 0) {
            setMode(m);
            if (m == MODE_QR) launchQr();
            if (m == MODE_SHOT) picker.launch("image/*");
        }
        consumeShare();
    }

    /** Called when text or an image was shared into SafeSage from another app. */
    public void consumeShare() {
        if (!isAdded() || etInput == null) return;
        String t = ShareInbox.takeText();
        Uri img = ShareInbox.takeImage();
        if (t != null) {
            String s = t.trim();
            boolean url = !s.contains(" ") && !s.contains("\n")
                    && (s.toLowerCase(Locale.ROOT).startsWith("http") || s.toLowerCase(Locale.ROOT).startsWith("www."));
            setMode(url ? MODE_URL : MODE_TEXT);
            etInput.setText(s.length() > 2000 ? s.substring(0, 2000) : s);
            runAnalysis();
        } else if (img != null) {
            setMode(MODE_SHOT);
            ocr(img);
        }
    }

    private void setMode(int m) {
        mode = m;
        for (int i = 0; i < chips.length; i++) chips[i].setSelected(i == m);
        etInput.setHint(HINTS[m]);
        etInput.setMinLines(m == MODE_ID || m == MODE_URL ? 2 : 5);
        btnAnalyze.setText(m == MODE_QR ? "Scan QR / Analyze" : m == MODE_SHOT ? "Pick screenshot / Analyze" : "Analyze");
        resultCard.setVisibility(View.GONE);
        tvStatus.setVisibility(View.GONE);
    }

    private void paste() {
        ClipboardManager cm = (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
            ClipData.Item item = cm.getPrimaryClip().getItemAt(0);
            CharSequence t = item.coerceToText(requireContext());
            if (t != null && t.toString().trim().length() > 0) {
                String s = t.toString();
                etInput.setText(s.length() > 2000 ? s.substring(0, 2000) : s);
                return;
            }
        }
        toast("Clipboard is empty");
    }

    private void onPrimary() {
        boolean empty = etInput.getText().toString().trim().isEmpty();
        if (mode == MODE_QR && empty) launchQr();
        else if (mode == MODE_SHOT && empty) picker.launch("image/*");
        else runAnalysis();
    }

    private void launchQr() {
        ScanOptions o = new ScanOptions()
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("Point at a QR code - nothing is opened or paid")
                .setBeepEnabled(false);
        qrLauncher.launch(o);
    }

    private void status(String s) {
        if (!isAdded()) return;
        tvStatus.setText(s);
        tvStatus.setVisibility(s == null || s.isEmpty() ? View.GONE : View.VISIBLE);
    }

    private void ocr(Uri uri) {
        try {
            InputImage image = InputImage.fromFilePath(requireContext(), uri);
            TextRecognizer rec = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS);
            status("Reading screenshot on your phone...");
            rec.process(image)
                    .addOnSuccessListener(t -> {
                        if (!isAdded()) return;
                        String text = t.getText() == null ? "" : t.getText().trim();
                        if (text.isEmpty()) { status("No text found in this image."); return; }
                        etInput.setText(text.length() > 2000 ? text.substring(0, 2000) : text);
                        status("");
                        runAnalysis();
                    })
                    .addOnFailureListener(e -> status("Could not read this image."));
        } catch (IOException e) {
            status("Could not open this image.");
        } catch (RuntimeException e) {
            status("Could not open this image.");
        }
    }

    private void runAnalysis() {
        hideKeyboard();
        String in = etInput.getText().toString().trim();
        if (in.isEmpty()) { etInput.setError("Required"); return; }
        if (in.length() > 2000) in = in.substring(0, 2000);
        currentInput = in;

        final RiskResult local;
        switch (mode) {
            case MODE_URL: local = RiskEngine.analyzeUrl(in); break;
            case MODE_QR: local = RiskEngine.analyzeQr(in); break;
            case MODE_OFFER: local = RiskEngine.analyzeOffer(in); break;
            case MODE_ID: local = RiskEngine.analyzeIdentifier(in); break;
            default: local = RiskEngine.analyzeText(in);
        }
        show(local);
        status("");

        if (swAi.getVisibility() == View.VISIBLE && swAi.isChecked() && Consent.online(requireContext())) {
            status("AI is reviewing...");
            btnAnalyze.setEnabled(false);
            AiClient.analyze(requireContext(), AI_TYPES[mode], in, new AiClient.Callback() {
                @Override public void onResult(RiskResult ai) {
                    if (!isAdded()) return;
                    btnAnalyze.setEnabled(true);
                    status("");
                    RiskResult merged = RiskEngine.merge(local, ai);
                    show(merged);
                    persist(merged);
                }
                @Override public void onError(String msg) {
                    if (!isAdded()) return;
                    btnAnalyze.setEnabled(true);
                    local.status = "PARTIAL";
                    local.checksSkipped.add("Claude AI second opinion unavailable: " + msg);
                    show(local);
                    status(msg + " - showing the rules-based result only.");
                    persist(local);
                }
            });
        } else {
            persist(local);
        }
    }

    private void persist(RiskResult r) {
        if (!isAdded()) return;
        if (Prefs.saveHistory(requireContext())) {
            int max = mode == MODE_URL || mode == MODE_QR || mode == MODE_ID ? 80 : 40;
            String p = currentInput.length() > max ? currentInput.substring(0, max) + "..." : currentInput;
            repo.save(TYPES[mode], p, r);
        }
        if (Prefs.shareStats(requireContext())) repo.saveStat(TYPES[mode], r);
    }

    private static String srcLabel(String s) {
        switch (s) {
            case "RULE": return "Rule";
            case "ADMIN_INTEL": return "Moderator list";
            case "NETWORK": return "Network check";
            case "EXTERNAL_INTEL": return "Threat intel";
            case "AI": return "AI opinion";
            default: return s;
        }
    }

    private String evidenceText(RiskResult r) {
        if (r.evidence.isEmpty()) return "No indicators were found in the checks that ran.";
        StringBuilder sb = new StringBuilder();
        for (RiskResult.Evidence e : r.evidence) {
            if (sb.length() > 0) sb.append('\n');
            sb.append("\u2022 [").append(srcLabel(e.source)).append("] ").append(e.text);
        }
        return sb.toString();
    }

    private String checksText(RiskResult r) {
        StringBuilder sb = new StringBuilder("Ran:");
        for (String c : r.checksRun) sb.append("\n\u2713 ").append(c);
        if (!r.checksSkipped.isEmpty()) {
            sb.append("\n\nNot verified:");
            for (String c : r.checksSkipped) sb.append("\n\u2717 ").append(c);
        }
        return sb.toString();
    }

    private void show(RiskResult r) {
        lastResult = r;
        resultCard.setVisibility(View.VISIBLE);
        gauge.setScore(r.score, UiUtil.levelColor(r.level));
        badge.setVerdict(r.verdict, r.level);
        tvVerdict.setText("Confidence " + r.confidence + "  |  Scan " + r.status.toLowerCase(Locale.ROOT)
                + "  |  Score " + r.score + "/100");
        tvCategory.setText(r.category);
        if (r.persona.isEmpty()) {
            tvPersona.setVisibility(View.GONE);
        } else {
            tvPersona.setVisibility(View.VISIBLE);
            String t = r.tactics.isEmpty() ? "" : "\nTactics used: " + RiskEngine.joinList(r.tactics);
            tvPersona.setText("Looks like: " + r.persona + t);
        }
        tvWarnings.setText(evidenceText(r));
        tvActions.setText(RiskEngine.bullets(r.actions));
        tvChecks.setText(checksText(r));
        tvMeta.setText("Scan ID " + r.scanId + "  |  " + r.engine + "\nStarted " + UiUtil.whenSec(r.startedAt)
                + "  |  completed " + UiUtil.whenSec(r.finishedAt));
        tvExplain.setText(r.explanation + "\nSafeSage gives advisory risk analysis only - not a legal, financial or law-enforcement decision.");
        btnReport.setVisibility(r.level == RiskLevel.LOW ? View.GONE : View.VISIBLE);
        boolean urlKind = "url".equals(r.kind) || "qr".equals(r.kind);
        btnDeep.setVisibility(urlKind && deepUrl() != null && !r.engine.contains("network checks") ? View.VISIBLE : View.GONE);
    }

    // ------------------------------------------------------------------ deep check (real network checks)
    private String deepUrl() {
        String s = currentInput == null ? "" : currentInput.trim();
        if (s.isEmpty() || s.contains(" ")) return null;
        String low = s.toLowerCase(Locale.ROOT);
        if (mode == MODE_URL || low.startsWith("http://") || low.startsWith("https://") || low.startsWith("www.")) return s;
        return null;
    }

    private void onDeep() {
        final String url = deepUrl();
        if (url == null || lastResult == null) return;
        Dialogs.confirm(requireContext(), "Run deep check?",
                "This looks up the site's DNS record, validates its TLS certificate and reads the domain's registration date. "
              + "Your phone performs a TLS handshake with the website's server, so the site can see your IP address. Nothing else is sent. Continue?",
                "Run deep check", () -> startDeep(url));
    }

    private void startDeep(final String url) {
        btnDeep.setEnabled(false);
        status("Running network checks (DNS, certificate, domain age)...");
        final RiskResult target = lastResult;
        NET.execute(() -> {
            try {
                LinkIntel.deepCheck(url, target);
            } catch (Exception e) {
                target.checksSkipped.add("Network checks stopped unexpectedly (" + e.getClass().getSimpleName() + ")");
                target.status = "PARTIAL";
            }
            if (!isAdded()) return;
            requireActivity().runOnUiThread(() -> { if (isAdded()) afterNetwork(url, target); });
        });
    }

    private void afterNetwork(final String url, final RiskResult r) {
        if (AiClient.isConfigured(requireContext()) && !Consent.online(requireContext())) {
            r.checksSkipped.add("Online threat databases: not allowed (Profile > Allow online second opinion)");
            finishDeep(r);
        } else if (AiClient.isConfigured(requireContext())) {
            status("Checking threat-intelligence sources...");
            AiClient.intel(requireContext(), url, new AiClient.IntelCallback() {
                @Override public void onResult(List<AiClient.IntelSource> sources, String retrievedAt) {
                    for (AiClient.IntelSource s : sources) LinkIntel.applyIntelSource(r, s.name, s.status, s.detail, retrievedAt);
                    finishDeep(r);
                }
                @Override public void onError(String message) {
                    r.checksSkipped.add("Threat-intelligence sources unavailable: " + message);
                    r.status = "PARTIAL";
                    finishDeep(r);
                }
            });
        } else {
            r.checksSkipped.add("Threat-intelligence sources (Safe Browsing / URLhaus / VirusTotal): not configured");
            finishDeep(r);
        }
    }

    private void finishDeep(RiskResult r) {
        if (!isAdded()) return;
        status("");
        btnDeep.setEnabled(true);
        show(r);
    }

    private void shareResult() {
        if (lastResult == null) return;
        RiskResult r = lastResult;
        StringBuilder sb = new StringBuilder("SafeSage check\n");
        sb.append("Verdict: ").append(r.verdict.label).append(" (score ").append(r.score).append("/100, confidence ").append(r.confidence).append(")\n");
        sb.append("Scan ID: ").append(r.scanId).append("  Status: ").append(r.status).append("\n");
        sb.append("Category: ").append(r.category).append("\n");
        if (!r.persona.isEmpty()) sb.append("Looks like: ").append(r.persona).append("\n");
        if (!r.warnings.isEmpty()) sb.append("\nEvidence\n").append(RiskEngine.bullets(r.warnings)).append("\n");
        if (!r.checksSkipped.isEmpty()) sb.append("\nNot verified\n").append(RiskEngine.bullets(r.checksSkipped)).append("\n");
        sb.append("\nWhat to do\n").append(RiskEngine.bullets(r.actions));
        sb.append("\n\nHelp: 1930 | cybercrime.gov.in");
        Intent s = new Intent(Intent.ACTION_SEND);
        s.setType("text/plain");
        s.putExtra(Intent.EXTRA_TEXT, sb.toString());
        startActivity(Intent.createChooser(s, "Share result"));
    }

    private String reportType() {
        String low = currentInput.toLowerCase(Locale.ROOT);
        if (mode == MODE_ID) return low.contains("@") ? "upi" : "phone";
        if (low.startsWith("upi://")) return "upi";
        if (mode == MODE_URL || low.startsWith("http") || low.startsWith("www.")) return "url";
        if (mode == MODE_QR) return "qr";
        return "text";
    }

    private void confirmReport() {
        Dialogs.confirm(requireContext(), "Report to moderators?",
                "Only the content you checked is sent for review. No personal details are published.",
                "Report", () -> repo.report(reportType(), currentInput, "",
                        ok -> toast("Thanks - sent for review"),
                        e -> toast("Could not send report")));
    }
}
