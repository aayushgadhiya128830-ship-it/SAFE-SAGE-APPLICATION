package com.safesage.user.fragments;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatDelegate;

import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.firebase.FirebaseNetworkException;
import com.google.firebase.auth.AuthCredential;
import com.google.firebase.auth.EmailAuthProvider;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.auth.UserProfileChangeRequest;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.SetOptions;
import com.safesage.user.R;
import com.safesage.user.activities.AuthActivity;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.models.ScanRecord;
import com.safesage.user.repositories.DataCleaner;
import com.safesage.user.security.SecureStore;
import com.safesage.user.utils.Consent;
import com.safesage.user.utils.ConsentDialogs;
import com.safesage.user.repositories.ScanRepository;
import com.safesage.user.repositories.StatsRepository;
import com.safesage.user.security.AppLock;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.Prefs;
import com.safesage.user.utils.UiUtil;

import java.util.HashMap;
import java.util.Map;

public class ProfileFragment extends BaseFragment {
    private TextView tvName, tvVerified;
    private SwitchMaterial swPin;
    private CompoundButton.OnCheckedChangeListener pinListener;

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_profile, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Profile & privacy", true);
        tvName = v.findViewById(R.id.tvName);
        tvVerified = v.findViewById(R.id.tvVerified);
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        refreshIdentity(u);
        ((TextView) v.findViewById(R.id.tvEmail)).setText(u != null && u.getEmail() != null ? u.getEmail() : "");
        if (u != null) u.reload().addOnCompleteListener(t -> { if (isAdded()) refreshIdentity(FirebaseAuth.getInstance().getCurrentUser()); });
        tvVerified.setOnClickListener(x -> {
            FirebaseUser cu = FirebaseAuth.getInstance().getCurrentUser();
            if (cu != null && !cu.isEmailVerified()) {
                cu.sendEmailVerification()
                        .addOnSuccessListener(r -> toast("Verification email sent. Check your inbox and spam folder."))
                        .addOnFailureListener(e -> toast("Could not send. Try again later."));
            }
        });

        SwitchMaterial swH = v.findViewById(R.id.swHistory);
        SwitchMaterial swS = v.findViewById(R.id.swStats);
        SwitchMaterial swOn = v.findViewById(R.id.swOnline);
        SwitchMaterial swE = v.findViewById(R.id.swElder);
        SwitchMaterial swD = v.findViewById(R.id.swDark);
        SwitchMaterial swShots = v.findViewById(R.id.swShots);
        swPin = v.findViewById(R.id.swPin);
        swH.setChecked(Prefs.saveHistory(requireContext()));
        swS.setChecked(Prefs.shareStats(requireContext()));
        swOn.setChecked(Consent.online(requireContext()));
        swE.setChecked(Prefs.elder(requireContext()));
        swD.setChecked(Prefs.dark(requireContext()));
        swShots.setChecked(Prefs.blockShots(requireContext()));
        swH.setOnCheckedChangeListener((x, on) -> Prefs.setSaveHistory(requireContext(), on));
        swS.setOnCheckedChangeListener((x, on) -> Prefs.setShareStats(requireContext(), on));
        swOn.setOnCheckedChangeListener((x, on) -> {
            if (!on) { Consent.setOnline(requireContext(), false); return; }
            if (Consent.online(requireContext())) return;
            x.setChecked(false);                                   // stays off until the user reads and agrees
            ConsentDialogs.askOnline(requireContext(), () -> swOn.setChecked(true));
        });
        swE.setOnCheckedChangeListener((x, on) -> {
            Prefs.setElder(requireContext(), on);
            requireActivity().recreate();
        });
        swD.setOnCheckedChangeListener((x, on) -> {
            Prefs.setDark(requireContext(), on);
            AppCompatDelegate.setDefaultNightMode(on ? AppCompatDelegate.MODE_NIGHT_YES : AppCompatDelegate.MODE_NIGHT_NO);
        });
        swShots.setOnCheckedChangeListener((x, on) -> {
            Prefs.setBlockShots(requireContext(), on);
            requireActivity().recreate();
        });

        pinListener = (x, on) -> { if (on) enablePin(); else disablePin(); };
        swPin.setChecked(AppLock.isEnabled(requireContext()));
        swPin.setOnCheckedChangeListener(pinListener);

        v.findViewById(R.id.btnEditName).setOnClickListener(x -> editName());
        v.findViewById(R.id.btnChangePw).setOnClickListener(x -> changePassword());
        v.findViewById(R.id.btnExport).setOnClickListener(x -> export());
        v.findViewById(R.id.btnComplaint).setOnClickListener(x -> complaint());
        v.findViewById(R.id.btnClear).setOnClickListener(x ->
                Dialogs.confirm(requireContext(), "Delete scan history?", "All your saved scans will be removed.",
                        "Delete", () -> new ScanRepository().deleteAll(() -> toast("History deleted"))));
        v.findViewById(R.id.btnLogout).setOnClickListener(x ->
                Dialogs.confirm(requireContext(), "Log out?", "You can log in again any time.", "Log out", () -> {
                    FirebaseAuth.getInstance().signOut();
                    AppLock.reset();
                    toAuth();
                }));
        v.findViewById(R.id.btnDelete).setOnClickListener(x ->
                Dialogs.confirm(requireContext(), "Delete account permanently?",
                        "Your scan history, incidents, family links and account will be removed. This cannot be undone.",
                        "Continue", this::deleteAccount));
    }

    private void refreshIdentity(@Nullable FirebaseUser u) {
        String name = u != null && u.getDisplayName() != null && !u.getDisplayName().trim().isEmpty()
                ? u.getDisplayName() : "SafeSage user";
        tvName.setText(name);
        if (u == null) { tvVerified.setText(""); return; }
        tvVerified.setText(u.isEmailVerified() ? "Email verified \u2713" : "Email not verified - tap to send a verification link");
        tvVerified.setTextColor(androidx.core.content.ContextCompat.getColor(requireContext(),
                u.isEmailVerified() ? R.color.skeu_green : R.color.skeu_amber));
    }

    // ---------------------------------------------------------------- PIN lock
    private void setPinSwitch(boolean on) {
        swPin.setOnCheckedChangeListener(null);
        swPin.setChecked(on);
        swPin.setOnCheckedChangeListener(pinListener);
    }

    private void enablePin() {
        Dialogs.form(requireContext(), "Set app PIN (4-6 digits)", new String[]{"New PIN", "Repeat PIN"},
                new int[]{Dialogs.NUMBER_PASSWORD, Dialogs.NUMBER_PASSWORD}, "Save", v -> {
                    if (!AppLock.isValidPin(v[0]) || !v[0].equals(v[1])) {
                        Dialogs.message(requireContext(), "PIN not set", "Enter the same PIN of 4 to 6 digits twice.");
                        setPinSwitch(false);
                        return;
                    }
                    AppLock.setPin(requireContext(), v[0]);
                    toast("App PIN lock is ON");
                }, () -> setPinSwitch(false));
    }

    private void disablePin() {
        Dialogs.form(requireContext(), "Enter your PIN to turn the lock off", new String[]{"Current PIN"},
                new int[]{Dialogs.NUMBER_PASSWORD}, "Turn off", v -> {
                    if (AppLock.check(requireContext(), v[0])) {
                        AppLock.disable(requireContext());
                        toast("App PIN lock is OFF");
                    } else {
                        toast("Wrong PIN");
                        setPinSwitch(true);
                    }
                }, () -> setPinSwitch(true));
    }

    // ---------------------------------------------------------------- account
    private void toAuth() {
        if (!isAdded()) return;
        Intent i = new Intent(requireContext(), AuthActivity.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(i);
        requireActivity().finish();
    }

    private void editName() {
        final FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) return;
        Dialogs.form(requireContext(), "Edit my name", new String[]{"Full name"}, new int[]{Dialogs.TEXT}, "Save", v -> {
            if (v[0].length() < 2) { toast("Enter a name"); return; }
            final String name = v[0].length() > 60 ? v[0].substring(0, 60) : v[0];
            u.updateProfile(new UserProfileChangeRequest.Builder().setDisplayName(name).build())
                    .addOnSuccessListener(r -> {
                        Map<String, Object> m = new HashMap<>();
                        m.put("displayName", name);
                        FirebaseFirestore.getInstance().collection("users").document(u.getUid()).set(m, SetOptions.merge());
                        if (isAdded()) { tvName.setText(name); toast("Name updated"); }
                    })
                    .addOnFailureListener(e -> toast("Could not update the name"));
        });
    }

    private void changePassword() {
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null || u.getEmail() == null) return;
        FirebaseAuth.getInstance().sendPasswordResetEmail(u.getEmail())
                .addOnSuccessListener(r -> toast("Password reset link sent to " + u.getEmail()))
                .addOnFailureListener(e -> toast("Could not send the link. Try again later."));
    }

    private void export() {
        final FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) return;
        new ScanRepository().loadHistory(list -> new StatsRepository().loadStats((xp, streak, quizzes) -> {
            if (!isAdded()) return;
            StringBuilder sb = new StringBuilder();
            sb.append("SafeSage data export\nAccount: ").append(u.getEmail()).append("\n");
            sb.append("XP: ").append(xp).append(", streak: ").append(streak).append(", quizzes: ").append(quizzes).append("\n\nScans:\n");
            for (ScanRecord r : list) {
                sb.append("- ").append(UiUtil.when(r.createdAt)).append(" | ").append(r.type).append(" | ")
                  .append(r.category).append(" | ").append(r.level).append(" | ").append(r.score)
                  .append(" | ").append(r.preview).append("\n");
            }
            Intent s = new Intent(Intent.ACTION_SEND);
            s.setType("text/plain");
            s.putExtra(Intent.EXTRA_TEXT, sb.toString());
            startActivity(Intent.createChooser(s, "Export my data"));
        }), e -> toast("Could not export right now"));
    }

    private void complaint() {
        final FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) return;
        Dialogs.form(requireContext(), "Send a complaint", new String[]{"Subject", "Describe the problem or abuse"},
                new int[]{Dialogs.TEXT, Dialogs.MULTILINE}, "Send", values -> {
                    if (values[0].length() < 3 || values[1].length() < 10) {
                        Dialogs.message(requireContext(), "Too short", "Please add a subject and a few details.");
                        return;
                    }
                    Map<String, Object> m = new HashMap<>();
                    m.put("uid", u.getUid());
                    m.put("email", u.getEmail() == null ? "" : u.getEmail());
                    m.put("subject", values[0].length() > 100 ? values[0].substring(0, 100) : values[0]);
                    m.put("message", values[1].length() > 800 ? values[1].substring(0, 800) : values[1]);
                    m.put("status", "open");
                    m.put("createdAt", FieldValue.serverTimestamp());
                    FirebaseFirestore.getInstance().collection("complaints").add(m)
                            .addOnSuccessListener(r -> toast("Thanks - our team will review it"))
                            .addOnFailureListener(e -> toast("Could not send. Try again later"));
                });
    }

    /** Removes everything SafeSage keeps on this phone: sealed secrets, the Keystore key, settings and consent. */
    private void wipeThisPhone() {
        Context app = requireContext().getApplicationContext();
        AppLock.disable(app);
        AppLock.clearFailures(app);
        SecureStore.wipeAll(app);
        Consent.clear(app);
        Prefs.clear(app);
    }

    /** Asks for the password first, so data is never deleted without the account being deletable. */
    private void deleteAccount() {
        final FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null || u.getEmail() == null) return;
        Dialogs.form(requireContext(), "Confirm your password", new String[]{"Password"},
                new int[]{Dialogs.PASSWORD}, "Delete forever", values -> {
                    AuthCredential cred = EmailAuthProvider.getCredential(u.getEmail(), values[0]);
                    u.reauthenticate(cred)
                            .addOnSuccessListener(r -> DataCleaner.deleteAllFor(u.getUid(), u.getEmail().toLowerCase(java.util.Locale.ROOT), () -> u.delete()
                                    .addOnSuccessListener(x -> { wipeThisPhone(); toAuth(); })
                                    .addOnFailureListener(e -> {
                                        if (!isAdded()) return;
                                        toast(e instanceof FirebaseNetworkException ? "No internet connection"
                                                : "Could not delete the account. Please try again");
                                    })))
                            .addOnFailureListener(e -> toast("Wrong password"));
                });
    }
}
