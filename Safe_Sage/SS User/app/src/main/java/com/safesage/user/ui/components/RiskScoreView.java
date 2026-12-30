package com.safesage.user.ui.components;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

import androidx.annotation.ColorRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;

import com.safesage.user.R;

/** Neumorphic circular gauge, 0-100, animated. */
public class RiskScoreView extends View {
    private final Paint plateDark = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint plateLight = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint plateFace = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint track = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arc = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint num = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sub = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF rect = new RectF();
    private final float dp;
    private float shown = 0f;
    private ValueAnimator anim;

    public RiskScoreView(@NonNull Context c) { this(c, null); }
    public RiskScoreView(@NonNull Context c, @Nullable AttributeSet a) {
        super(c, a);
        dp = getResources().getDisplayMetrics().density;
        plateDark.setColor(ContextCompat.getColor(c, R.color.skeu_shadow));
        plateLight.setColor(ContextCompat.getColor(c, R.color.skeu_highlight));
        plateFace.setColor(ContextCompat.getColor(c, R.color.skeu_face_top));
        track.setStyle(Paint.Style.STROKE);
        track.setStrokeWidth(12 * dp);
        track.setColor(ContextCompat.getColor(c, R.color.skeu_shadow));
        arc.setStyle(Paint.Style.STROKE);
        arc.setStrokeWidth(12 * dp);
        arc.setStrokeCap(Paint.Cap.ROUND);
        arc.setColor(ContextCompat.getColor(c, R.color.skeu_teal));
        num.setTextAlign(Paint.Align.CENTER);
        num.setTypeface(Typeface.DEFAULT_BOLD);
        num.setTextSize(42 * dp);
        num.setColor(ContextCompat.getColor(c, R.color.skeu_text_primary));
        sub.setTextAlign(Paint.Align.CENTER);
        sub.setTextSize(13 * dp);
        sub.setColor(ContextCompat.getColor(c, R.color.skeu_text_secondary));
    }

    public void setScore(int score, @ColorRes int colorRes) {
        arc.setColor(ContextCompat.getColor(getContext(), colorRes));
        if (anim != null) anim.cancel();
        anim = ValueAnimator.ofFloat(shown, Math.max(0, Math.min(100, score)));
        anim.setDuration(700);
        anim.setInterpolator(new DecelerateInterpolator());
        anim.addUpdateListener(v -> { shown = (float) v.getAnimatedValue(); invalidate(); });
        anim.start();
    }

    @Override
    protected void onMeasure(int w, int h) {
        int def = (int) (170 * dp);
        int size = Math.min(resolveSize(def, w), resolveSize(def, h));
        setMeasuredDimension(size, size);
    }

    @Override
    protected void onDraw(Canvas c) {
        float cx = getWidth() / 2f, cy = getHeight() / 2f;
        float plate = Math.min(cx, cy) - 8 * dp;
        c.drawCircle(cx + 4 * dp, cy + 4 * dp, plate, plateDark);
        c.drawCircle(cx - 4 * dp, cy - 4 * dp, plate, plateLight);
        c.drawCircle(cx, cy, plate, plateFace);
        float r = plate - 18 * dp;
        rect.set(cx - r, cy - r, cx + r, cy + r);
        c.drawArc(rect, 0, 360, false, track);
        c.drawArc(rect, -90, 360f * shown / 100f, false, arc);
        c.drawText(String.valueOf(Math.round(shown)), cx, cy + 10 * dp, num);
        c.drawText("/ 100", cx, cy + 32 * dp, sub);
    }

    @Override
    protected void onDetachedFromWindow() {
        if (anim != null) anim.cancel();
        super.onDetachedFromWindow();
    }
}
