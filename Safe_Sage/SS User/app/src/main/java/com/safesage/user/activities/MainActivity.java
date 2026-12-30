package com.safesage.user.activities;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentManager;

import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.safesage.user.R;
import com.safesage.user.base.BaseActivity;
import com.safesage.user.fragments.CoachFragment;
import com.safesage.user.fragments.HomeFragment;
import com.safesage.user.fragments.MoreFragment;
import com.safesage.user.fragments.ScanFragment;
import com.safesage.user.fragments.ShieldFragment;
import com.safesage.user.repositories.AppConfig;
import com.safesage.user.repositories.PatternSync;
import com.safesage.user.repositories.UserRepository;
import com.safesage.user.security.AppLock;
import com.safesage.user.ui.components.EmergencyActionCard;
import com.safesage.user.utils.NetworkMonitor;
import com.safesage.user.utils.ShareInbox;

/**
 * Launcher + host of the bottom-navigation tabs. Also receives text / images shared from other apps,
 * launcher shortcuts, the optional PIN lock and the offline banner.
 */
public class MainActivity extends BaseActivity {
    private BottomNavigationView nav;
    private View maintenancePanel, lockPanel;
    private TextView tvOffline;
    private EditText etPin;
    private final NetworkMonitor monitor = new NetworkMonitor();
    private int pendingMode = -1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ShareInbox.capture(getIntent());
        final FirebaseUser u = FirebaseAuth.getInstance().getCurrentUser();
        if (u == null) { toAuth(); return; }

        setContentView(R.layout.activity_main);
        nav = findViewById(R.id.bottomNav);
        maintenancePanel = findViewById(R.id.maintenancePanel);
        lockPanel = findViewById(R.id.lockPanel);
        tvOffline = findViewById(R.id.tvOffline);
        etPin = findViewById(R.id.etPin);
        findViewById(R.id.btnMaintRetry).setOnClickListener(v -> loadConfig());
        findViewById(R.id.btnUnlock).setOnClickListener(v -> tryUnlock());
        findViewById(R.id.btnLockLogout).setOnClickListener(v -> {
            FirebaseAuth.getInstance().signOut();
            AppLock.reset();
            toAuth();
        });

        nav.setOnItemSelectedListener(item -> {
            FragmentManager fm = getSupportFragmentManager();
            fm.popBackStack(null, FragmentManager.POP_BACK_STACK_INCLUSIVE);
            show(forId(item.getItemId()));
            return true;
        });
        if (savedInstanceState == null) nav.setSelectedItemId(R.id.nav_home);

        UserRepository.touch(u);
        UserRepository.checkSuspended(u, suspended -> {
            if (suspended) {
                FirebaseAuth.getInstance().signOut();
                Toast.makeText(this, "This account has been suspended. Contact support.", Toast.LENGTH_LONG).show();
                toAuth();
            }
        });
        PatternSync.sync();
        loadConfig();
        if (savedInstanceState == null) handleIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        ShareInbox.capture(intent);
        if (nav != null) handleIntent(intent);
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (nav == null) return;
        monitor.start(this, online -> tvOffline.setVisibility(online ? View.GONE : View.VISIBLE));
        if (AppLock.shouldLock(this)) showLock();
    }

    @Override
    protected void onStop() {
        super.onStop();
        monitor.stop();
        AppLock.onStop();
    }

    // ------------------------------------------------------------ intents
    private void handleIntent(Intent i) {
        if (i == null) return;
        String shortcut = i.getStringExtra("shortcut");
        if ("scan_qr".equals(shortcut)) openScan(ScanFragment.MODE_QR);
        else if ("panic".equals(shortcut)) nav.setSelectedItemId(R.id.nav_shield);
        else if ("coach".equals(shortcut)) nav.setSelectedItemId(R.id.nav_coach);
        i.removeExtra("shortcut");
        if (ShareInbox.hasPending()) deliverShare();
    }

    private void deliverShare() {
        Fragment f = getSupportFragmentManager().findFragmentById(R.id.container);
        if (f instanceof ScanFragment) ((ScanFragment) f).consumeShare();
        else nav.setSelectedItemId(R.id.nav_scan);
    }

    // ------------------------------------------------------------ lock
    private void showLock() {
        etPin.setText("");
        etPin.setError(null);
        lockPanel.setVisibility(View.VISIBLE);
        etPin.requestFocus();
    }

    private void tryUnlock() {
        long wait = AppLock.waitMillis(this);
        if (wait > 0) {
            etPin.setError("Too many wrong PINs. Try again in " + ((wait + 999) / 1000) + " s");
            return;
        }
        String pin = etPin.getText().toString();
        if (AppLock.check(this, pin)) {
            AppLock.markUnlocked(this);
            lockPanel.setVisibility(View.GONE);
            InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) imm.hideSoftInputFromWindow(etPin.getWindowToken(), 0);
        } else {
            int n = AppLock.fail(this);
            etPin.setText("");
            if (n >= 8) {
                FirebaseAuth.getInstance().signOut();
                AppLock.clearFailures(this);
                AppLock.reset();
                Toast.makeText(this, "Too many wrong PINs. Logged out for your safety.", Toast.LENGTH_LONG).show();
                toAuth();
            } else {
                long w = AppLock.waitMillis(this);
                etPin.setError(w > 0 ? "Wrong PIN. Wait " + ((w + 999) / 1000) + " s before the next try"
                        : "Wrong PIN (" + n + " wrong so far)");
            }
        }
    }

    // ------------------------------------------------------------ config + nav
    private void loadConfig() {
        AppConfig.load(() -> {
            if (isFinishing() || isDestroyed()) return;
            maintenancePanel.setVisibility(AppConfig.maintenance ? View.VISIBLE : View.GONE);
            ((EmergencyActionCard) findViewById(R.id.maintenanceCard)).setSubtitle(AppConfig.maintenanceMessage);
            nav.getMenu().findItem(R.id.nav_coach).setVisible(AppConfig.coachEnabled);
        });
    }

    private void toAuth() {
        Intent i = new Intent(this, AuthActivity.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
        startActivity(i);
        finish();
    }

    private Fragment forId(int id) {
        if (id == R.id.nav_scan) return new ScanFragment();
        if (id == R.id.nav_coach) return new CoachFragment();
        if (id == R.id.nav_shield) return new ShieldFragment();
        if (id == R.id.nav_more) return new MoreFragment();
        return new HomeFragment();
    }

    private void show(@NonNull Fragment f) {
        getSupportFragmentManager().beginTransaction()
                .setReorderingAllowed(true)
                .replace(R.id.container, f)
                .commit();
    }

    public void openTab(int navId) { nav.setSelectedItemId(navId); }

    public void openScan(int mode) {
        pendingMode = mode;
        nav.setSelectedItemId(R.id.nav_scan);
    }

    public int consumeMode() {
        int m = pendingMode;
        pendingMode = -1;
        return m;
    }
}
