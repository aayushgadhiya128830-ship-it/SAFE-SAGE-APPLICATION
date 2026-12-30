package com.safesage.user.fragments;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.safesage.user.R;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.repositories.StatsRepository;

/** Scam Simulation Academy: scenario quiz with XP, streak and badges. */
public class AcademyFragment extends BaseFragment {
    // {question, optA, optB, optC, correctIndex, explanation}
    private static final String[][] Q = {
        {"A caller says they are from your bank and asks for the OTP 'to stop fraud'.",
         "Share it quickly", "Hang up and call the number on your bank's official website", "Share only the first 3 digits",
         "1", "Banks never ask for OTPs. Any OTP request is a scam."},
        {"A video call from 'CBI' says you are under digital arrest and must transfer money for verification.",
         "Comply and stay on the call", "Transfer to a 'safe' account", "Disconnect, tell family, dial 1930",
         "2", "'Digital arrest' is not a legal procedure. Real agencies never demand money on calls."},
        {"A QR code says 'Scan to receive Rs 5000'.",
         "Scan and enter your UPI PIN", "Never enter a PIN to receive money - it is a scam", "Scan it from a friend's phone",
         "1", "You only enter a UPI PIN to PAY. Receiving money never needs your PIN."},
        {"A Telegram job offer asks for a Rs 2000 registration fee.",
         "Pay - it's small", "Ask for a refund promise", "Ignore - genuine employers don't charge fees",
         "2", "Upfront fees for jobs are a classic advance-fee scam."},
        {"'Support' asks you to install AnyDesk to fix your refund.",
         "Install and share the code", "Refuse - remote apps give full access to your phone", "Install but don't open it",
         "1", "Remote-access apps let scammers see your screen and OTPs."},
        {"You get an SMS: 'Your electricity will be cut tonight. Call this number now.'",
         "Call immediately", "Check the bill on the official provider app or website", "Forward it to friends",
         "1", "Threat-and-urgency messages are designed to stop you thinking. Verify on official channels."},
        {"A voice that sounds like your son calls: 'Dad, I'm in trouble, send money now!'",
         "Send money at once", "Ask for the family Safe Word and call back on his saved number", "Stay on the line and ask for UPI details",
         "1", "Voice cloning is real. Hang up and call back on the saved number."},
        {"A WhatsApp group promises 'guaranteed 5% daily profit' on trading.",
         "Join with a small amount", "Skip it - guaranteed returns do not exist", "Share it to earn bonus",
         "1", "Fixed daily profits are a hallmark of investment fraud."},
    };

    private int idx = 0, correct = 0;
    private int[] order;
    private TextView tvProgress, tvQuestion, tvFeedback;
    private final Button[] opts = new Button[3];
    private Button btnNext;
    private boolean answered;

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_academy, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Scam Academy", true);
        tvProgress = v.findViewById(R.id.tvProgress);
        tvQuestion = v.findViewById(R.id.tvQuestion);
        tvFeedback = v.findViewById(R.id.tvFeedback);
        opts[0] = v.findViewById(R.id.btnA);
        opts[1] = v.findViewById(R.id.btnB);
        opts[2] = v.findViewById(R.id.btnC);
        btnNext = v.findViewById(R.id.btnNext);
        for (int i = 0; i < 3; i++) {
            final int k = i;
            opts[i].setOnClickListener(x -> answer(k));
        }
        btnNext.setOnClickListener(x -> {
            if (idx >= Q.length) { idx = 0; correct = 0; shuffle(); }
            render();
        });
        shuffle();
        render();
    }

    private void shuffle() {
        order = new int[Q.length];
        for (int i = 0; i < order.length; i++) order[i] = i;
        java.util.Random rnd = new java.util.Random();
        for (int i = order.length - 1; i > 0; i--) {
            int j = rnd.nextInt(i + 1);
            int t = order[i]; order[i] = order[j]; order[j] = t;
        }
    }

    private void render() {
        answered = false;
        tvFeedback.setText("");
        btnNext.setVisibility(View.GONE);
        for (Button o : opts) o.setVisibility(View.VISIBLE);
        String[] q = Q[order[idx]];
        tvProgress.setText("Question " + (idx + 1) + " of " + Q.length);
        tvQuestion.setText(q[0]);
        for (int i = 0; i < 3; i++) opts[i].setText(q[i + 1]);
    }

    private void answer(int k) {
        if (answered) return;
        answered = true;
        String[] q = Q[order[idx]];
        boolean ok = k == Integer.parseInt(q[4]);
        if (ok) correct++;
        tvFeedback.setText((ok ? "Correct! " : "Not quite. ") + q[5]);
        idx++;
        btnNext.setVisibility(View.VISIBLE);
        if (idx >= Q.length) {
            for (Button o : opts) o.setVisibility(View.GONE);
            tvQuestion.setText("Done! Score " + correct + "/" + Q.length + "  (+" + (correct * 10) + " XP)");
            tvProgress.setText("Academy complete");
            btnNext.setText("Play again");
            new StatsRepository().addQuizResult(correct, Q.length, (xp, streak, quizzes) -> {
                if (!isAdded()) return;
                tvProgress.setText("Badge: " + StatsRepository.badgeFor(xp) + "  \u00B7  " + xp + " XP  \u00B7  "
                        + streak + "-day streak");
            });
        } else {
            btnNext.setText("Next");
        }
    }
}
