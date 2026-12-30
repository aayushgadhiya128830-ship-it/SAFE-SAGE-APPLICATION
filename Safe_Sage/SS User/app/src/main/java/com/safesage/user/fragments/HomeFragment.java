package com.safesage.user.fragments;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.Query;
import com.safesage.user.R;
import com.safesage.user.activities.MainActivity;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.repositories.AppConfig;
import com.safesage.user.models.ScanRecord;
import com.safesage.user.repositories.ScanRepository;
import com.safesage.user.repositories.StatsRepository;
import com.safesage.user.utils.UiUtil;
import com.safesage.user.ui.components.RiskScoreView;

import java.util.Calendar;

public class HomeFragment extends BaseFragment {
    private static final String[] TIPS = {
        "Banks never ask for your OTP, PIN or CVV - not even to 'cancel' a transaction.",
        "You never need to enter a UPI PIN to receive money.",
        "Real police and CBI do not do 'digital arrest' or ask for money on video calls.",
        "Hover before you tap: shortened links (bit.ly) hide where you are going.",
        "Pause for 60 seconds before acting on any urgent message. Scammers hate delay.",
        "Set a family Safe Word to beat voice-clone calls asking for urgent money.",
        "Never install APK files or remote-access apps (AnyDesk, TeamViewer) on a stranger's request.",
    };

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_home, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        final MainActivity a = (MainActivity) requireActivity();
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        String name = "there";
        if (u != null) {
            if (u.getDisplayName() != null && !u.getDisplayName().trim().isEmpty()) name = u.getDisplayName().trim().split(" ")[0];
            else if (u.getEmail() != null) name = u.getEmail().split("@")[0];
        }
        ((TextView) v.findViewById(R.id.tvGreeting)).setText("Hi, " + name);

        final RiskScoreView gauge = v.findViewById(R.id.gauge);
        final TextView badge = v.findViewById(R.id.tvBadge);
        final TextView streak = v.findViewById(R.id.tvStreak);
        gauge.setScore(30, R.color.skeu_amber);
        badge.setText(StatsRepository.badgeFor(0));
        new StatsRepository().loadStats((xp, st, quizzes) -> {
            if (!isAdded()) return;
            int s = StatsRepository.safetyScore(xp);
            gauge.setScore(s, s >= 70 ? R.color.skeu_green : s >= 50 ? R.color.skeu_teal : R.color.skeu_amber);
            badge.setText(StatsRepository.badgeFor(xp));
            streak.setText(st > 0 ? st + "-day learning streak  \u00B7  " + xp + " XP" : xp + " XP");
        });

        final TextView tvTotal = v.findViewById(R.id.tvStatTotal);
        final TextView tvRisky = v.findViewById(R.id.tvStatRisky);
        final TextView tvSaved = v.findViewById(R.id.tvStatSaved);
        final TextView tvLast = v.findViewById(R.id.tvLastScan);
        new ScanRepository().loadHistory(list -> {
            if (!isAdded()) return;
            int risky = 0, saved = 0;
            for (ScanRecord r : list) {
                if (r.score >= 60) risky++;
                if (r.saved) saved++;
            }
            tvTotal.setText(String.valueOf(list.size()));
            tvRisky.setText(String.valueOf(risky));
            tvSaved.setText(String.valueOf(saved));
            if (!list.isEmpty()) {
                ScanRecord last = list.get(0);
                tvLast.setText("Last check: " + last.category + " (" + last.score + "/100) \u00B7 " + UiUtil.when(last.createdAt));
            }
        }, e -> { });
        v.findViewById(R.id.cardStats).setOnClickListener(x -> push(new HistoryFragment()));

        int day = Calendar.getInstance().get(Calendar.DAY_OF_YEAR);
        ((TextView) v.findViewById(R.id.tvTip)).setText(TIPS[day % TIPS.length]);

        final View alertCard = v.findViewById(R.id.cardAlert);
        FirebaseFirestore.getInstance().collection("notifications")
                .orderBy("createdAt", Query.Direction.DESCENDING).limit(1).get()
                .addOnSuccessListener(snap -> {
                    if (!isAdded() || snap.isEmpty()) return;
                    DocumentSnapshot d = snap.getDocuments().get(0);
                    ((TextView) v.findViewById(R.id.tvAlertTitle)).setText(d.getString("title"));
                    ((TextView) v.findViewById(R.id.tvAlertBody)).setText(d.getString("body"));
                    alertCard.setVisibility(View.VISIBLE);
                });
        alertCard.setOnClickListener(x -> push(new NotificationsFragment()));

        v.findViewById(R.id.cardText).setOnClickListener(x -> a.openScan(ScanFragment.MODE_TEXT));
        v.findViewById(R.id.cardUrl).setOnClickListener(x -> a.openScan(ScanFragment.MODE_URL));
        v.findViewById(R.id.cardQr).setOnClickListener(x -> a.openScan(ScanFragment.MODE_QR));
        v.findViewById(R.id.cardShot).setOnClickListener(x -> a.openScan(ScanFragment.MODE_SHOT));
        v.findViewById(R.id.cardId).setOnClickListener(x -> a.openScan(ScanFragment.MODE_ID));
        v.findViewById(R.id.cardLibrary).setOnClickListener(x -> push(new LibraryFragment()));
        View coach = v.findViewById(R.id.cardCoach);
        coach.setVisibility(AppConfig.coachEnabled ? View.VISIBLE : View.INVISIBLE);
        coach.setOnClickListener(x -> a.openTab(R.id.nav_coach));
        v.findViewById(R.id.cardAcademy).setOnClickListener(x -> push(new AcademyFragment()));
        v.findViewById(R.id.cardEmergency).setOnClickListener(x -> a.openTab(R.id.nav_shield));
    }
}
