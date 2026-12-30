package com.safesage.admin.adapters;

import android.graphics.drawable.GradientDrawable;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.ColorUtils;
import androidx.recyclerview.widget.RecyclerView;

import com.safesage.admin.R;
import com.safesage.admin.models.Row;

import java.util.ArrayList;
import java.util.List;

public class RowAdapter extends RecyclerView.Adapter<RecyclerView.ViewHolder> {
    private final List<Row> items = new ArrayList<>();

    public void submit(List<Row> rows) {
        items.clear();
        items.addAll(rows);
        notifyDataSetChanged();
    }

    @Override public int getItemViewType(int position) { return items.get(position).type; }
    @Override public int getItemCount() { return items.size(); }

    @NonNull @Override
    public RecyclerView.ViewHolder onCreateViewHolder(@NonNull ViewGroup p, int type) {
        LayoutInflater inf = LayoutInflater.from(p.getContext());
        if (type == Row.SECTION) return new SectionVH(inf.inflate(R.layout.item_section, p, false));
        return new ItemVH(inf.inflate(R.layout.item_row, p, false));
    }

    @Override
    public void onBindViewHolder(@NonNull RecyclerView.ViewHolder h, int position) {
        Row r = items.get(position);
        if (h instanceof SectionVH) {
            ((SectionVH) h).title.setText(r.title);
            return;
        }
        ItemVH v = (ItemVH) h;
        v.title.setText(r.title);
        v.sub.setText(r.subtitle);
        v.sub.setVisibility(r.subtitle == null || r.subtitle.isEmpty() ? View.GONE : View.VISIBLE);
        if (r.tag == null || r.tag.isEmpty()) {
            v.tag.setVisibility(View.GONE);
        } else {
            int color = ContextCompat.getColor(v.itemView.getContext(), r.tagColor == 0 ? R.color.skeu_teal : r.tagColor);
            GradientDrawable g = new GradientDrawable();
            g.setCornerRadius(100f * v.itemView.getResources().getDisplayMetrics().density);
            g.setColor(color);
            v.tag.setBackground(g);
            v.tag.setTextColor(ContextCompat.getColor(v.itemView.getContext(),
                    ColorUtils.calculateLuminance(color) > 0.5 ? R.color.skeu_navy : R.color.skeu_white));
            v.tag.setText(r.tag);
            v.tag.setVisibility(View.VISIBLE);
        }
        final Row row = r;
        if (row.onClick != null) v.itemView.setOnClickListener(x -> row.onClick.run());
        else v.itemView.setOnClickListener(null);
        if (row.onLong != null) {
            v.itemView.setOnLongClickListener(x -> { row.onLong.run(); return true; });
        } else {
            v.itemView.setOnLongClickListener(null);
        }
        v.itemView.setClickable(row.onClick != null || row.onLong != null);
    }

    static class SectionVH extends RecyclerView.ViewHolder {
        final TextView title;
        SectionVH(View v) { super(v); title = v.findViewById(R.id.sectionTitle); }
    }

    static class ItemVH extends RecyclerView.ViewHolder {
        final TextView title, sub, tag;
        ItemVH(View v) {
            super(v);
            title = v.findViewById(R.id.rowTitle);
            sub = v.findViewById(R.id.rowSub);
            tag = v.findViewById(R.id.rowTag);
        }
    }
}
