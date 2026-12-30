package com.safesage.admin.fragments;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.firebase.firestore.DocumentReference;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.SetOptions;
import com.safesage.admin.R;
import com.safesage.admin.base.BaseFragment;
import com.safesage.admin.repositories.AuditRepository;
import com.safesage.admin.ui.components.StateView;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** System configuration, feature flags and risk thresholds (appConfiguration/config). */
public class ConfigFragment extends BaseFragment {
    private StateView state;
    private View content;
    private SwitchMaterial swMaint, swAi, swCoach, swRadar, swFamily;
    private EditText etMsg, etMedium, etHigh, etCritical, etAiUrls;
    private DocumentReference ref;

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_config, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Configuration", true);
        state = v.findViewById(R.id.state);
        content = v.findViewById(R.id.content);
        swMaint = v.findViewById(R.id.swMaint);
        swAi = v.findViewById(R.id.swAi);
        swCoach = v.findViewById(R.id.swCoach);
        swRadar = v.findViewById(R.id.swRadar);
        swFamily = v.findViewById(R.id.swFamily);
        etMsg = v.findViewById(R.id.etMaintMsg);
        etMedium = v.findViewById(R.id.etMedium);
        etHigh = v.findViewById(R.id.etHigh);
        etCritical = v.findViewById(R.id.etCritical);
        etAiUrls = v.findViewById(R.id.etAiUrls);
        ref = FirebaseFirestore.getInstance().collection("appConfiguration").document("config");
        v.findViewById(R.id.btnSave).setOnClickListener(x -> save());
        load();
    }

    private static boolean flag(DocumentSnapshot d, String k, boolean def) {
        Boolean b = d.getBoolean(k);
        return b == null ? def : b;
    }

    private void load() {
        state.showLoading();
        content.setVisibility(View.GONE);
        ref.get().addOnSuccessListener(d -> {
            if (!isAdded()) return;
            swMaint.setChecked(flag(d, "maintenance", false));
            swAi.setChecked(flag(d, "aiEnabled", true));
            swCoach.setChecked(flag(d, "coachEnabled", true));
            swRadar.setChecked(flag(d, "radarEnabled", true));
            swFamily.setChecked(flag(d, "familyEnabled", true));
            String m = d.getString("maintenanceMessage");
            etMsg.setText(m == null ? "SafeSage is under maintenance. Please try again soon." : m);
            Long a = d.getLong("thresholdMedium"), h = d.getLong("thresholdHigh"), c = d.getLong("thresholdCritical");
            etMedium.setText(String.valueOf(a == null ? 30 : a));
            etHigh.setText(String.valueOf(h == null ? 60 : h));
            etCritical.setText(String.valueOf(c == null ? 80 : c));
            Object urls = d.get("aiProxyUrls");
            StringBuilder ub = new StringBuilder();
            if (urls instanceof List) for (Object o : (List<?>) urls) if (o instanceof String) ub.append(ub.length() > 0 ? "\n" : "").append((String) o);
            etAiUrls.setText(ub.toString());
            state.hide();
            content.setVisibility(View.VISIBLE);
        }).addOnFailureListener(e -> {
            if (isAdded()) state.showError("Could not load configuration", this::load);
        });
    }

    private void save() {
        int m, h, c;
        try {
            m = Integer.parseInt(etMedium.getText().toString().trim());
            h = Integer.parseInt(etHigh.getText().toString().trim());
            c = Integer.parseInt(etCritical.getText().toString().trim());
        } catch (Exception e) { toast("Thresholds must be numbers"); return; }
        if (!(m > 0 && m < h && h < c && c <= 100)) { toast("Use 0 < medium < high < critical <= 100"); return; }
        List<String> urls = new ArrayList<>();
        for (String line : etAiUrls.getText().toString().split("\\r?\\n")) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            if (!t.matches("^https://[A-Za-z0-9.-]+(/[^\\s]*)?$") || t.length() > 200) { toast("Not a valid https URL: " + (t.length() > 40 ? t.substring(0, 40) + "..." : t)); return; }
            urls.add(t);
        }
        if (urls.size() > 3) { toast("Use at most 3 backend URLs"); return; }
        Map<String, Object> map = new HashMap<>();
        map.put("aiProxyUrls", urls);
        map.put("maintenance", swMaint.isChecked());
        map.put("aiEnabled", swAi.isChecked());
        map.put("coachEnabled", swCoach.isChecked());
        map.put("radarEnabled", swRadar.isChecked());
        map.put("familyEnabled", swFamily.isChecked());
        String msg = etMsg.getText().toString().trim();
        map.put("maintenanceMessage", msg.isEmpty() ? "SafeSage is under maintenance. Please try again soon." : msg);
        map.put("thresholdMedium", m);
        map.put("thresholdHigh", h);
        map.put("thresholdCritical", c);
        ref.set(map, SetOptions.merge()).addOnSuccessListener(x -> {
            AuditRepository.log("config_update", "maintenance=" + swMaint.isChecked() + ", ai=" + swAi.isChecked() + ", backends=" + urls.size() + ", thresholds " + m + "/" + h + "/" + c);
            toast("Saved. User apps pick it up on next launch.");
        }).addOnFailureListener(e -> toast("Save failed (admin only)"));
    }
}
