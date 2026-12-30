package com.safesage.admin.ui.components;

import android.content.Context;
import android.content.res.TypedArray;
import android.util.AttributeSet;
import android.view.LayoutInflater;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.safesage.admin.R;

public class EmergencyActionCard extends LinearLayout {
    private final TextView title, subtitle;

    public EmergencyActionCard(@NonNull Context c) { this(c, null); }
    public EmergencyActionCard(@NonNull Context c, @Nullable AttributeSet a) {
        super(c, a);
        setOrientation(VERTICAL);
        setBackgroundResource(R.drawable.bg_emergency_card);
        int p = getResources().getDimensionPixelSize(R.dimen.skeu_padding);
        setPadding(p, p, p, p);
        LayoutInflater.from(c).inflate(R.layout.view_emergency_card, this, true);
        title = findViewById(R.id.eacTitleTv);
        subtitle = findViewById(R.id.eacSubtitleTv);
        if (a != null) {
            TypedArray t = c.obtainStyledAttributes(a, R.styleable.EmergencyActionCard);
            title.setText(t.getString(R.styleable.EmergencyActionCard_eacTitle));
            subtitle.setText(t.getString(R.styleable.EmergencyActionCard_eacSubtitle));
            t.recycle();
        }
    }

    public void setTitle(CharSequence s) { title.setText(s); }
    public void setSubtitle(CharSequence s) { subtitle.setText(s); }
}
