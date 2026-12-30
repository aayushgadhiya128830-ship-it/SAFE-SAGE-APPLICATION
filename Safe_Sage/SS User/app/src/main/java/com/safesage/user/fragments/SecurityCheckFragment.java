package com.safesage.user.fragments;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;

import com.safesage.user.R;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.security.DeviceChecks;
import com.safesage.user.ui.components.RiskScoreView;
import com.safesage.user.utils.Prefs;

/** Part 1: facts MEASURED on this phone. Part 2: a 12-point habits self-assessment (self-reported). Answers stay on the phone. */
public class SecurityCheckFragment extends BaseFragment {
    // {statement, tip shown when NOT ticked}
    private static final String[][] ITEMS = {
        {"My phone has a screen lock (PIN, pattern or fingerprint)", "Set a screen lock so a lost phone cannot open your banking apps."},
        {"2-step verification is ON for my Google / email account", "Turn on 2-step verification so a stolen password is not enough."},
        {"I never share OTP, PIN or CVV with anyone", "Banks, police and companies never need your OTP, PIN or CVV."},
        {"I install apps only from Google Play", "Never install APK files sent on WhatsApp or SMS."},
        {"My phone software and apps are up to date", "Install updates; they fix security holes scammers use."},
        {"I do not click links in unknown SMS / WhatsApp messages", "Check suspicious links with SafeSage before opening them."},
        {"Bank SMS / UPI alerts are switched ON", "Alerts help you spot a fraud transaction within minutes."},
        {"I use different passwords for email and banking", "Reusing passwords lets one leak open all accounts."},
        {"No remote-access app (AnyDesk, TeamViewer) is installed", "Uninstall remote apps you do not use; scammers ask for them."},
        {"My family has a Safe Word for urgent money calls", "Create a Safe Word in More > Safe Words and share it in person."},
        {"I know the cyber crime helpline 1930", "Save 1930 in your phone. Reporting fast can freeze stolen money."},
        {"I pause and verify before acting on any urgent call or message", "Scammers rely on panic. Take 60 seconds and verify on an official number."},
    };

    private CheckBox[] boxes;
    private RiskScoreView gauge;
    private TextView tvGrade, tvTips;

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_check, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Security check-up", true);
        gauge = v.findViewById(R.id.gauge);
        tvGrade = v.findViewById(R.id.tvGrade);
        tvTips = v.findViewById(R.id.tvTips);
        LinearLayout list = v.findViewById(R.id.checkList);
        addMeasured(list);

        int mask = Prefs.checkMask(requireContext());
        boxes = new CheckBox[ITEMS.length];
        for (int i = 0; i < ITEMS.length; i++) {
            CheckBox cb = new CheckBox(requireContext());
            cb.setText(ITEMS[i][0]);
            cb.setTextColor(ContextCompat.getColor(requireContext(), R.color.skeu_text_primary));
            cb.setChecked((mask & (1 << i)) != 0);
            cb.setPadding(8, 14, 8, 14);
            cb.setOnCheckedChangeListener((x, on) -> update());
            list.addView(cb);
            boxes[i] = cb;
        }
        update();
    }

    /** Real measurements first: a questionnaire cannot tell you whether a phone has a screen lock, this can. */
    private void addMeasured(LinearLayout list) {
        TextView h = new TextView(requireContext());
        h.setText("Checked on this phone (measured)");
        h.setTextSize(16);
        h.setTextColor(ContextCompat.getColor(requireContext(), R.color.skeu_text_primary));
        h.setPadding(8, 8, 8, 8);
        list.addView(h);
        for (DeviceChecks.Item it : DeviceChecks.run(requireContext())) {
            TextView t = new TextView(requireContext());
            String mark = it.status == DeviceChecks.Status.OK ? "\u2713 " : it.status == DeviceChecks.Status.WARN ? "\u26A0 " : "? ";
            t.setText(mark + it.label + "\n    " + it.detail);
            t.setTextColor(ContextCompat.getColor(requireContext(), it.status == DeviceChecks.Status.WARN ? R.color.skeu_amber : R.color.skeu_text_primary));
            t.setPadding(8, 10, 8, 10);
            list.addView(t);
        }
        TextView h2 = new TextView(requireContext());
        h2.setText("Your habits (you answer these, SafeSage cannot check them)");
        h2.setTextSize(16);
        h2.setTextColor(ContextCompat.getColor(requireContext(), R.color.skeu_text_primary));
        h2.setPadding(8, 24, 8, 8);
        list.addView(h2);
    }

    private void update() {
        int mask = 0, done = 0;
        StringBuilder tips = new StringBuilder();
        for (int i = 0; i < boxes.length; i++) {
            if (boxes[i].isChecked()) { mask |= (1 << i); done++; }
            else tips.append("\u2022 ").append(ITEMS[i][1]).append('\n');
        }
        Prefs.setCheckMask(requireContext(), mask);
        int score = done * 100 / boxes.length;
        int color = score >= 80 ? R.color.skeu_green : score >= 50 ? R.color.skeu_teal : R.color.skeu_amber;
        gauge.setScore(score, color);
        tvGrade.setText((score >= 80 ? "Strong habits" : score >= 50 ? "Good habits, improve a few" : "Habits need attention") + " (self-reported)");
        tvTips.setText(tips.length() == 0 ? "Excellent! You follow every safety habit. Keep it up and help your family do the same."
                : "Do these next:\n" + tips.toString().trim());
    }
}
