package com.safesage.user.fragments;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.speech.tts.TextToSpeech;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.safesage.user.R;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.repositories.FamilyRepository;
import com.safesage.user.security.TrustedContacts;
import com.safesage.user.utils.Dialogs;
import java.util.List;
import com.safesage.user.utils.UiUtil;

import java.util.Date;
import java.util.Locale;

/** Digital Arrest Emergency Shield + Panic mode. */
public class ShieldFragment extends BaseFragment {
    private static final String WARNING =
            "Stop. Do not share your O T P, PIN or bank details. Do not transfer money. "
          + "Real police never ask for money on a video call. Hang up and call one nine three zero.";
    private TextToSpeech tts;
    private boolean ttsReady;
    private CheckBox[] checks;

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_shield, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Emergency Shield", false);
        checks = new CheckBox[]{v.findViewById(R.id.ck1), v.findViewById(R.id.ck2), v.findViewById(R.id.ck3),
                v.findViewById(R.id.ck4), v.findViewById(R.id.ck5)};
        tts = new TextToSpeech(requireContext().getApplicationContext(), status -> {
            if (status == TextToSpeech.SUCCESS && tts != null) {
                tts.setLanguage(new Locale("en", "IN"));
                ttsReady = true;
            }
        });

        v.findViewById(R.id.btnPanic).setOnClickListener(x -> panic());
        v.findViewById(R.id.btnSos).setOnClickListener(x -> {
            FamilyRepository.sendSos("Possible digital-arrest / fake-authority scam", new FamilyRepository.Result() {
                @Override public void ok(String m) { toast(m); }
                @Override public void fail(String m) { toast(m); }
            });
        });
        v.findViewById(R.id.btnTrusted).setOnClickListener(x -> callTrusted());
        v.findViewById(R.id.btnIncident).setOnClickListener(x -> push(new IncidentsFragment()));
        v.findViewById(R.id.btnCall).setOnClickListener(x ->
                startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930"))));
        v.findViewById(R.id.btnReportWeb).setOnClickListener(x ->
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://cybercrime.gov.in"))));
        v.findViewById(R.id.btnShare).setOnClickListener(x -> shareSummary());
    }

    private void callTrusted() {
        final List<TrustedContacts.Contact> list = TrustedContacts.list(requireContext());
        if (list.isEmpty()) {
            toast("Add a trusted contact first");
            push(new TrustedContactsFragment());
            return;
        }
        String[] names = new String[list.size()];
        for (int i = 0; i < names.length; i++) names[i] = list.get(i).name + "  " + list.get(i).number;
        Dialogs.choose(requireContext(), "Call who?", names, which ->
                startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(list.get(which).number)))));
    }

    private void shareSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("SafeSage incident summary\n");
        sb.append("Time: ").append(UiUtil.when(new Date())).append("\n");
        sb.append("Type: Possible digital-arrest / fake-authority scam\n");
        sb.append("Status:\n");
        for (CheckBox c : checks) sb.append(c.isChecked() ? " [x] " : " [ ] ").append(c.getText()).append("\n");
        sb.append("\nHelp: National Cyber Crime Helpline 1930 | cybercrime.gov.in");
        Intent s = new Intent(Intent.ACTION_SEND);
        s.setType("text/plain");
        s.putExtra(Intent.EXTRA_TEXT, sb.toString());
        startActivity(Intent.createChooser(s, "Share incident summary"));
    }

    private void panic() {
        if (ttsReady && tts != null) tts.speak(WARNING, TextToSpeech.QUEUE_FLUSH, null, "panic");
        new MaterialAlertDialogBuilder(requireContext())
                .setTitle("STOP - This is a known scam pattern")
                .setMessage("\u2022 Do NOT send money\n\u2022 Do NOT share OTP / PIN / screen\n"
                        + "\u2022 Hang up the call\n\u2022 Call 1930 and a family member")
                .setCancelable(false)
                .setPositiveButton("Call 1930", (d, w) -> {
                    if (tts != null) tts.stop();
                    startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930")));
                })
                .setNeutralButton("Alert family", (d, w) -> {
                    if (tts != null) tts.stop();
                    FamilyRepository.sendSos("PANIC: suspected scam in progress", new FamilyRepository.Result() {
                        @Override public void ok(String m) { toast(m); }
                        @Override public void fail(String m) { toast(m); }
                    });
                })
                .setNegativeButton("I'm safe now", (d, w) -> { if (tts != null) tts.stop(); })
                .show();
    }

    @Override
    public void onDestroyView() {
        if (tts != null) { tts.stop(); tts.shutdown(); tts = null; }
        ttsReady = false;
        super.onDestroyView();
    }
}
