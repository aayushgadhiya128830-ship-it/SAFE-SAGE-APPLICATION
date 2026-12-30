package com.safesage.admin.base;

import android.content.Context;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.TextView;
import android.widget.Toast;

import androidx.fragment.app.Fragment;

import com.safesage.admin.R;

public abstract class BaseFragment extends Fragment {

    /** Wires the shared header (back button + title). */
    protected void header(View root, String title, boolean back) {
        TextView t = root.findViewById(R.id.hdrTitle);
        if (t != null) t.setText(title);
        View b = root.findViewById(R.id.hdrBack);
        if (b != null) {
            b.setVisibility(back ? View.VISIBLE : View.GONE);
            b.setOnClickListener(v -> {
                if (isAdded()) requireActivity().getSupportFragmentManager().popBackStack();
            });
        }
    }

    protected void headerAction(View root, String label, Runnable action) {
        View a = root.findViewById(R.id.hdrAction);
        if (a instanceof TextView) {
            ((TextView) a).setText(label);
            a.setVisibility(label == null ? View.GONE : View.VISIBLE);
            a.setOnClickListener(v -> action.run());
        }
    }

    protected void hideKeyboard() {
        if (!isAdded()) return;
        View focus = requireActivity().getCurrentFocus();
        if (focus != null) {
            InputMethodManager imm = (InputMethodManager) requireContext().getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) imm.hideSoftInputFromWindow(focus.getWindowToken(), 0);
        }
    }

    protected void toast(String s) {
        if (isAdded()) Toast.makeText(requireContext(), s, Toast.LENGTH_SHORT).show();
    }

    protected void push(Fragment f) {
        if (!isAdded()) return;
        requireActivity().getSupportFragmentManager().beginTransaction()
                .setReorderingAllowed(true)
                .replace(R.id.container, f)
                .addToBackStack(null)
                .commit();
    }
}
