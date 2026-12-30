package com.safesage.admin.ui.components;

import android.content.Context;
import android.util.AttributeSet;
import android.widget.FrameLayout;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.safesage.admin.R;

/** Raised skeuomorphic container. */
public class SkeuomorphicCard extends FrameLayout {
    public SkeuomorphicCard(@NonNull Context c) { this(c, null); }
    public SkeuomorphicCard(@NonNull Context c, @Nullable AttributeSet a) { this(c, a, 0); }
    public SkeuomorphicCard(@NonNull Context c, @Nullable AttributeSet a, int d) {
        super(c, a, d);
        setBackgroundResource(R.drawable.bg_skeu_card);
        int p = getResources().getDimensionPixelSize(R.dimen.skeu_padding);
        setPadding(p, p, p, p);
    }
}
