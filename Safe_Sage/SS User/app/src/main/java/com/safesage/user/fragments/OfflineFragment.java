package com.safesage.user.fragments;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.safesage.user.R;
import com.safesage.user.base.BaseFragment;

/** Static safety content that works with no internet. */
public class OfflineFragment extends BaseFragment {
    @Nullable @Override
    public View onCreateView(@NonNull LayoutInflater i, @Nullable ViewGroup c, @Nullable Bundle b) {
        return i.inflate(R.layout.fragment_offline, c, false);
    }

    @Override
    public void onViewCreated(@NonNull View v, @Nullable Bundle b) {
        header(v, "Offline Vault", true);
        v.findViewById(R.id.btnCall1930).setOnClickListener(x ->
                startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930"))));
        v.findViewById(R.id.btnCall112).setOnClickListener(x ->
                startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:112"))));
    }
}
