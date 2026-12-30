package com.safesage.admin.fragments;

import android.content.Intent;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatDelegate;

import com.google.android.material.switchmaterial.SwitchMaterial;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.safesage.admin.R;
import com.safesage.admin.activities.AuthActivity;
import com.safesage.admin.base.BaseFragment;
import com.safesage.admin.repositories.Session;
import com.safesage.admin.utils.Prefs;

public class AdminProfileFragment extends BaseFragment {
    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_admin_profile, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Admin profile", true);
        FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        ((TextView) v.findViewById(R.id.tvEmail)).setText(u != null && u.getEmail() != null ? u.getEmail() : "");
        ((TextView) v.findViewById(R.id.tvRole)).setText("Role: " + Session.role);
        ((TextView) v.findViewById(R.id.tvUid)).setText(u != null ? "User ID: " + u.getUid() : "");

        SwitchMaterial sw = v.findViewById(R.id.swDark);
        sw.setChecked(Prefs.dark(requireContext()));
        sw.setOnCheckedChangeListener((x, on) -> {
            Prefs.setDark(requireContext(), on);
            AppCompatDelegate.setDefaultNightMode(on ? AppCompatDelegate.MODE_NIGHT_YES : AppCompatDelegate.MODE_NIGHT_NO);
        });
        v.findViewById(R.id.btnLogout).setOnClickListener(x -> {
            FirebaseAuth.getInstance().signOut();
            Session.role = "";
            Intent i = new Intent(requireContext(), AuthActivity.class);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
            startActivity(i);
            requireActivity().finish();
        });
    }
}
