package com.safesage.admin.ui.components;

import android.content.Context;
import android.content.res.TypedArray;
import android.util.AttributeSet;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.widget.AppCompatButton;
import androidx.core.content.ContextCompat;

import com.safesage.admin.R;

/** Raised when idle, pressed-in when touched. app:skeuDanger="true" gives the red emergency style. */
public class SkeuomorphicButton extends AppCompatButton {
    public SkeuomorphicButton(@NonNull Context c) { this(c, null); }
    public SkeuomorphicButton(@NonNull Context c, @Nullable AttributeSet a) {
        this(c, a, androidx.appcompat.R.attr.buttonStyle);
    }
    public SkeuomorphicButton(@NonNull Context c, @Nullable AttributeSet a, int d) {
        super(c, a, d);
        boolean danger = false;
        if (a != null) {
            TypedArray t = c.obtainStyledAttributes(a, R.styleable.SkeuomorphicButton);
            danger = t.getBoolean(R.styleable.SkeuomorphicButton_skeuDanger, false);
            t.recycle();
        }
        setBackgroundResource(danger ? R.drawable.bg_skeu_button_danger : R.drawable.bg_skeu_button);
        setTextColor(ContextCompat.getColor(c, danger ? R.color.skeu_white : R.color.skeu_navy));
        setAllCaps(false);
        setTextSize(16f);
        setMinHeight(getResources().getDimensionPixelSize(R.dimen.skeu_min_touch));
        setStateListAnimator(null);
    }
}
