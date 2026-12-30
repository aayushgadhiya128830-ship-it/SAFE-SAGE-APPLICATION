package com.safesage.admin.ui.components;

import android.content.Context;
import android.util.AttributeSet;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.safesage.admin.R;

/** Loading / empty / error placeholder. */
public class StateView extends FrameLayout {
    private final ProgressBar progress;
    private final TextView message;
    private final View retry;

    public StateView(@NonNull Context c) { this(c, null); }
    public StateView(@NonNull Context c, @Nullable AttributeSet a) {
        super(c, a);
        LayoutInflater.from(c).inflate(R.layout.view_state, this, true);
        progress = findViewById(R.id.stateProgress);
        message = findViewById(R.id.stateMessage);
        retry = findViewById(R.id.stateRetry);
        setVisibility(GONE);
    }

    public void showLoading() {
        setVisibility(VISIBLE);
        progress.setVisibility(VISIBLE);
        message.setVisibility(GONE);
        retry.setVisibility(GONE);
    }

    public void showEmpty(String msg) {
        setVisibility(VISIBLE);
        progress.setVisibility(GONE);
        message.setVisibility(VISIBLE);
        message.setText(msg);
        retry.setVisibility(GONE);
    }

    public void showError(String msg, Runnable onRetry) {
        showEmpty(msg);
        retry.setVisibility(VISIBLE);
        retry.setOnClickListener(v -> onRetry.run());
    }

    public void hide() { setVisibility(GONE); }
}
