package com.safesage.user.fragments;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.switchmaterial.SwitchMaterial;
import com.safesage.user.R;
import com.safesage.user.adapters.ChatAdapter;
import com.safesage.user.base.BaseFragment;
import com.safesage.user.models.ChatMsg;
import com.safesage.user.network.AiClient;
import com.safesage.user.utils.Consent;
import com.safesage.user.utils.ConsentDialogs;
import com.safesage.user.repositories.AppConfig;
import com.safesage.user.risk.CoachEngine;

/** Step-by-step guidance during a live scam. Works offline; AI is optional. */
public class CoachFragment extends BaseFragment {
    private final ChatAdapter adapter = new ChatAdapter();
    private RecyclerView rv;
    private EditText etMsg;
    private SwitchMaterial swAi;

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_coach, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Scam Coach", false);
        rv = v.findViewById(R.id.rv);
        etMsg = v.findViewById(R.id.etMsg);
        swAi = v.findViewById(R.id.swAi);
        LinearLayoutManager lm = new LinearLayoutManager(requireContext());
        lm.setStackFromEnd(true);
        rv.setLayoutManager(lm);
        rv.setAdapter(adapter);
        swAi.setVisibility(AppConfig.aiEnabled && AiClient.isConfigured(requireContext()) ? View.VISIBLE : View.GONE);
        swAi.setOnCheckedChangeListener((x, on) -> {
            if (on && !Consent.online(requireContext())) {
                x.setChecked(false);                               // stays off until the user reads and agrees
                ConsentDialogs.askOnline(requireContext(), () -> swAi.setChecked(true));
            }
        });
        if (adapter.getItemCount() == 0) {
            adapter.add(new ChatMsg(false, "I'm your SafeSage coach. Tell me what is happening right now - "
                    + "for example \"someone from my bank is asking for an OTP\" - and I'll guide you step by step. "
                    + "Never share OTP, PIN or money while you are unsure."));
        }
        v.findViewById(R.id.btnSend).setOnClickListener(x -> send());
        final String[] prompts = {"Someone is asking me for an OTP", "I got a video call from CBI police saying I am under digital arrest",
                "Someone sent me a UPI collect request to receive money", "I already sent money to a scammer",
                "A job offer asks for a registration fee"};
        final int[] ids = {R.id.qp1, R.id.qp2, R.id.qp3, R.id.qp4, R.id.qp5};
        for (int i = 0; i < ids.length; i++) {
            final String text = prompts[i];
            v.findViewById(ids[i]).setOnClickListener(x -> { etMsg.setText(text); send(); });
        }
    }

    private void bot(String text) {
        if (!isAdded()) return;
        rv.scrollToPosition(adapter.add(new ChatMsg(false, text)));
    }

    private void send() {
        final String text = etMsg.getText().toString().trim();
        if (text.isEmpty()) return;
        etMsg.setText("");
        hideKeyboard();
        rv.scrollToPosition(adapter.add(new ChatMsg(true, text)));

        if (swAi.getVisibility() == View.VISIBLE && swAi.isChecked() && Consent.online(requireContext())) {
            AiClient.coach(requireContext(), text, new AiClient.TextCallback() {
                @Override public void onReply(String reply) { bot(reply); }
                @Override public void onError(String message) {
                    bot(CoachEngine.reply(text) + "\n\n(" + message + " - offline guidance shown.)");
                }
            });
        } else {
            bot(CoachEngine.reply(text));
        }
    }
}
