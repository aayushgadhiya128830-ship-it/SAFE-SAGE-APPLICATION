package com.safesage.admin.ui.components;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.util.AttributeSet;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;

import com.safesage.admin.R;

import java.util.ArrayList;
import java.util.List;

/** Small neumorphic bar chart (up to ~7 bars). */
public class BarChartView extends View {
    private final List<String> labels = new ArrayList<>();
    private final List<Integer> values = new ArrayList<>();
    private final Paint bar = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shade = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint light = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint txt = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF r = new RectF();
    private final float dp;

    public BarChartView(@NonNull Context c) { this(c, null); }
    public BarChartView(@NonNull Context c, @Nullable AttributeSet a) {
        super(c, a);
        dp = getResources().getDisplayMetrics().density;
        bar.setColor(ContextCompat.getColor(c, R.color.skeu_teal));
        shade.setColor(ContextCompat.getColor(c, R.color.skeu_shadow));
        light.setColor(ContextCompat.getColor(c, R.color.skeu_highlight));
        txt.setColor(ContextCompat.getColor(c, R.color.skeu_text_secondary));
        txt.setTextAlign(Paint.Align.CENTER);
        txt.setTextSize(11 * dp);
    }

    public void setData(List<String> l, List<Integer> v) {
        labels.clear(); values.clear();
        labels.addAll(l); values.addAll(v);
        invalidate();
    }

    @Override
    protected void onMeasure(int w, int h) {
        setMeasuredDimension(resolveSize((int) (300 * dp), w), resolveSize((int) (190 * dp), h));
    }

    @Override
    protected void onDraw(Canvas c) {
        int n = values.size();
        if (n == 0) {
            c.drawText("No data yet", getWidth() / 2f, getHeight() / 2f, txt);
            return;
        }
        int max = 1;
        for (int v : values) max = Math.max(max, v);
        float top = 22 * dp, bottom = getHeight() - 30 * dp;
        float slot = getWidth() / (float) n;
        float bw = Math.min(slot * 0.55f, 46 * dp);
        for (int i = 0; i < n; i++) {
            float cx = slot * i + slot / 2f;
            float h = (bottom - top) * values.get(i) / max;
            r.set(cx - bw / 2, bottom - h, cx + bw / 2, bottom);
            r.offset(3 * dp, 3 * dp);
            c.drawRoundRect(r, 8 * dp, 8 * dp, shade);
            r.offset(-6 * dp, -6 * dp);
            c.drawRoundRect(r, 8 * dp, 8 * dp, light);
            r.offset(3 * dp, 3 * dp);
            c.drawRoundRect(r, 8 * dp, 8 * dp, bar);
            c.drawText(String.valueOf(values.get(i)), cx, bottom - h - 6 * dp, txt);
            String lb = labels.get(i);
            if (lb.length() > 9) lb = lb.substring(0, 8) + ".";
            c.drawText(lb, cx, getHeight() - 10 * dp, txt);
        }
    }
}
