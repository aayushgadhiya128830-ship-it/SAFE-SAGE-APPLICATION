package com.safesage.admin.utils;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Handler;
import android.os.Looper;

/** Tells the UI when the phone goes offline / online. */
public final class NetworkMonitor {
    public interface Listener { void onChanged(boolean online); }

    private ConnectivityManager cm;
    private ConnectivityManager.NetworkCallback callback;
    private final Handler main = new Handler(Looper.getMainLooper());

    public static boolean isOnline(Context c) {
        ConnectivityManager m = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (m == null) return true;
        Network n = m.getActiveNetwork();
        if (n == null) return false;
        NetworkCapabilities nc = m.getNetworkCapabilities(n);
        return nc != null && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }

    public void start(final Context ctx, final Listener l) {
        stop();
        final Context app = ctx.getApplicationContext();
        cm = (ConnectivityManager) app.getSystemService(Context.CONNECTIVITY_SERVICE);
        l.onChanged(isOnline(app));
        if (cm == null) return;
        callback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) { main.post(() -> l.onChanged(true)); }
            @Override public void onLost(Network network) { main.post(() -> l.onChanged(isOnline(app))); }
        };
        try { cm.registerDefaultNetworkCallback(callback); } catch (Exception e) { callback = null; }
    }

    public void stop() {
        if (cm != null && callback != null) {
            try { cm.unregisterNetworkCallback(callback); } catch (Exception ignored) { }
        }
        callback = null;
    }
}
