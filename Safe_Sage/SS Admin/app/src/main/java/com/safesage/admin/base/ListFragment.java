package com.safesage.admin.base;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.safesage.admin.R;
import com.safesage.admin.adapters.RowAdapter;
import com.safesage.admin.models.Row;
import com.safesage.admin.ui.components.StateView;

import java.util.List;

/** Generic "title + list of rows" screen with loading / empty / error handling. */
public abstract class ListFragment extends BaseFragment {
    protected StateView state;
    protected RowAdapter adapter = new RowAdapter();

    protected abstract String title();
    /** Fetch data, then call show(...) or fail(...). */
    protected abstract void load();

    protected boolean hasBack() { return true; }
    protected String actionLabel() { return null; }
    protected void onAction() {}

    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_list, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, title(), hasBack());
        headerAction(v, actionLabel(), this::onAction);
        state = v.findViewById(R.id.state);
        RecyclerView rv = v.findViewById(R.id.rv);
        rv.setLayoutManager(new LinearLayoutManager(requireContext()));
        rv.setAdapter(adapter);
        reload();
    }

    protected void reload() {
        if (state == null || !isAdded()) return;
        state.showLoading();
        load();
    }

    protected void show(List<Row> rows, String emptyMessage) {
        if (!isAdded() || state == null) return;
        adapter.submit(rows);
        if (rows.isEmpty()) state.showEmpty(emptyMessage); else state.hide();
    }

    protected void fail(String message) {
        if (isAdded() && state != null) state.showError(message, this::reload);
    }
}
