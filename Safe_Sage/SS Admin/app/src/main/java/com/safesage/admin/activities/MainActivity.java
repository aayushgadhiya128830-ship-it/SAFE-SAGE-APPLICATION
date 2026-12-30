package com.safesage.admin.activities;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentManager;

import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.FirebaseFirestore;
import com.safesage.admin.R;
import com.safesage.admin.base.BaseActivity;
import com.safesage.admin.fragments.DashboardFragment;
import com.safesage.admin.fragments.MoreFragment;
import com.safesage.admin.fragments.PatternsFragment;
import com.safesage.admin.fragments.ReportsFragment;
import com.safesage.admin.fragments.UsersFragment;
import com.safesage.admin.repositories.Session;
import com.safesage.admin.ui.components.StateView;
import com.safesage.admin.utils.NetworkMonitor;

/** Launcher. Verifies the staff role from the admins collection before showing anything. */
public class MainActivity extends BaseActivity {
    private BottomNavigationView nav;
    private View deniedPanel;
    private StateView startState;
    private FirebaseUser user;
    private final NetworkMonitor monitor = new NetworkMonitor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        user = FirebaseAuth.getInstance().getCurrentUser();
        if (user == null) { toAuth(); return; }

        setContentView(R.layout.activity_main);
        nav = findViewById(R.id.bottomNav);
        deniedPanel = findViewById(R.id.deniedPanel);
        startState = findViewById(R.id.startState);
        ((TextView) findViewById(R.id.tvUid)).setText(user.getUid());

        findViewById(R.id.btnCopy).setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("uid", user.getUid()));
                Toast.makeText(this, "User ID copied", Toast.LENGTH_SHORT).show();
            }
        });
        findViewById(R.id.btnRetry).setOnClickListener(v -> checkAccess());
        findViewById(R.id.btnLogoutDenied).setOnClickListener(v -> {
            FirebaseAuth.getInstance().signOut();
            toAuth();
        });

        nav.setOnItemSelectedListener(item -> {
            FragmentManager fm = getSupportFragmentManager();
            fm.popBackStack(null, FragmentManager.POP_BACK_STACK_INCLUSIVE);
            show(forId(item.getItemId()));
            return true;
        });
        checkAccess();
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (nav == null) return;
        monitor.start(this, online -> findViewById(R.id.tvOffline).setVisibility(online ? View.GONE : View.VISIBLE));
    }

    @Override
    protected void onStop() {
        super.onStop();
        monitor.stop();
    }

    private void checkAccess() {
        deniedPanel.setVisibility(View.GONE);
        startState.showLoading();
        FirebaseFirestore.getInstance().collection("admins").document(user.getUid()).get()
                .addOnSuccessListener(d -> {
                    if (isFinishing() || isDestroyed()) return;
                    startState.hide();
                    if (!d.exists()) { denied("Not on the staff list yet."); return; }
                    String r = d.getString("role");
                    Session.role = "moderator".equals(r) ? "moderator" : "admin";
                    openApp();
                })
                .addOnFailureListener(e -> {
                    if (isFinishing() || isDestroyed()) return;
                    startState.hide();
                    denied("Could not verify access. Check your internet and that the Firestore rules from "
                            + "firestore.rules are published.");
                });
    }

    private void denied(String info) {
        Session.role = "";
        nav.setVisibility(View.GONE);
        ((TextView) findViewById(R.id.tvDeniedInfo)).setText(info);
        deniedPanel.setVisibility(View.VISIBLE);
    }

    private void openApp() {
        nav.setVisibility(View.VISIBLE);
        boolean admin = Session.isAdmin();
        nav.getMenu().findItem(R.id.nav_patterns).setVisible(admin);
        nav.getMenu().findItem(R.id.nav_users).setVisible(admin);
        nav.setSelectedItemId(admin ? R.id.nav_dash : R.id.nav_reports);
    }

    private void toAuth() {
        Intent i = new Intent(this, AuthActivity.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(i);
        finish();
    }

    private Fragment forId(int id) {
        if (id == R.id.nav_patterns) return new PatternsFragment();
        if (id == R.id.nav_reports) return new ReportsFragment();
        if (id == R.id.nav_users) return new UsersFragment();
        if (id == R.id.nav_more) return new MoreFragment();
        return new DashboardFragment();
    }

    private void show(@NonNull Fragment f) {
        getSupportFragmentManager().beginTransaction()
                .setReorderingAllowed(true)
                .replace(R.id.container, f)
                .commit();
    }
}
