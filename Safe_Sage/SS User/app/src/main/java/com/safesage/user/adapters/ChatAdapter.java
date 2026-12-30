package com.safesage.user.adapters;

import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.RecyclerView;

import com.safesage.user.R;
import com.safesage.user.models.ChatMsg;

import java.util.ArrayList;
import java.util.List;

public class ChatAdapter extends RecyclerView.Adapter<ChatAdapter.VH> {
    private final List<ChatMsg> items = new ArrayList<>();

    public int add(ChatMsg m) {
        items.add(m);
        notifyItemInserted(items.size() - 1);
        return items.size() - 1;
    }

    @Override public int getItemViewType(int position) { return items.get(position).mine ? 1 : 0; }
    @Override public int getItemCount() { return items.size(); }

    @NonNull @Override
    public VH onCreateViewHolder(@NonNull ViewGroup p, int type) {
        int layout = type == 1 ? R.layout.item_chat_me : R.layout.item_chat_bot;
        return new VH(LayoutInflater.from(p.getContext()).inflate(layout, p, false));
    }

    @Override
    public void onBindViewHolder(@NonNull VH h, int i) { h.text.setText(items.get(i).text); }

    static class VH extends RecyclerView.ViewHolder {
        final TextView text;
        VH(View v) { super(v); text = v.findViewById(R.id.msgText); }
    }
}
