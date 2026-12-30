package com.safesage.user.ui.components;

import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.util.AttributeSet;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.widget.AppCompatTextView;
import androidx.core.content.ContextCompat;

import com.safesage.user.R;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;
import com.safesage.user.utils.UiUtil;

public class ThreatBadge extends AppCompatTextView {
    public ThreatBadge(@NonNull Context c) { this(c, null); }
    public ThreatBadge(@NonNull Context c, @Nullable AttributeSet a) { this(c, a, 0); }
    public ThreatBadge(@NonNull Context c, @Nullable AttributeSet a, int d) {
        super(c, a, d);
        float dp = getResources().getDisplayMetrics().density;
        setTypeface(Typeface.DEFAULT_BOLD);
        setTextSize(12f);
        setPadding((int) (12 * dp), (int) (5 * dp), (int) (12 * dp), (int) (5 * dp));
        setLevel(RiskLevel.LOW);
    }

    /** Shows the verdict (not just the score band). */
    public void setVerdict(RiskResult.Verdict v, RiskLevel l) {
        int color = UiUtil.verdictColor(v, l);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(100f * getResources().getDisplayMetrics().density);
        g.setColor(ContextCompat.getColor(getContext(), color));
        setBackground(g);
        boolean light = color == R.color.skeu_red_dark || color == R.color.skeu_red || color == R.color.skeu_slate;
        setTextColor(ContextCompat.getColor(getContext(), light ? R.color.skeu_white : R.color.skeu_navy));
        setText(v.label);
    }

    public void setLevel(RiskLevel l) {
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(100f * getResources().getDisplayMetrics().density);
        g.setColor(ContextCompat.getColor(getContext(), UiUtil.levelColor(l)));
        setBackground(g);
        boolean dark = l == RiskLevel.HIGH || l == RiskLevel.CRITICAL;
        setTextColor(ContextCompat.getColor(getContext(), dark ? R.color.skeu_white : R.color.skeu_navy));
        setText(l.label());
    }
}
