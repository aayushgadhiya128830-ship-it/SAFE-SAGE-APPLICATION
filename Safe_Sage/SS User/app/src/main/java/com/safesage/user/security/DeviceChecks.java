package com.safesage.user.security;

import android.app.KeyguardManager;
import android.content.Context;
import android.content.pm.PackageManager;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Facts about THIS phone, measured (not self-reported). Nothing here leaves the phone, and no permission is needed:
 * the remote-access check looks only for the fixed package names below (declared in the manifest as <queries>).
 */
public final class DeviceChecks {
    private DeviceChecks() {}

    public enum Status { OK, WARN, UNKNOWN }

    public static final class Item {
        public final String label, detail;
        public final Status status;
        Item(String label, Status status, String detail) { this.label = label; this.status = status; this.detail = detail; }
    }

    public static List<Item> run(Context c) {
        List<Item> out = new ArrayList<>();

        KeyguardManager km = (KeyguardManager) c.getSystemService(Context.KEYGUARD_SERVICE);
        boolean secure = km != null && km.isDeviceSecure();
        out.add(new Item("Screen lock", secure ? Status.OK : Status.WARN,
                secure ? "A PIN, pattern, password or fingerprint is set." : "No screen lock: anyone who picks up this phone can open your apps. Set one in Settings > Security."));

        SecureStore.Protection pr = SecureStore.protection(c);
        out.add(new Item("SafeSage secrets (PIN, safe words, trusted contacts)",
                pr == SecureStore.Protection.HARDWARE ? Status.OK : pr == SecureStore.Protection.SOFTWARE ? Status.WARN : Status.UNKNOWN,
                pr == SecureStore.Protection.HARDWARE ? "Sealed with a key held inside the phone's secure hardware."
                        : pr == SecureStore.Protection.SOFTWARE ? "Sealed with a key stored by Android's software keystore (this phone has no secure hardware for it)."
                        : "The Android keystore could not be used, so these values are stored without a device key."));

        boolean pin = AppLock.isEnabled(c);
        out.add(new Item("SafeSage app lock", pin ? Status.OK : Status.WARN, pin ? "Turned on." : "Off. Turn it on in Profile if others use this phone."));

        int adb = 0;
        try { adb = Settings.Global.getInt(c.getContentResolver(), Settings.Global.ADB_ENABLED, 0); } catch (Exception ignored) { }
        out.add(new Item("USB debugging", adb == 0 ? Status.OK : Status.WARN,
                adb == 0 ? "Off." : "On. Turn it off in Developer options unless you are developing; a connected computer could read this phone."));

        List<String> remote = installedRemoteApps(c.getPackageManager());
        out.add(new Item("Remote-access apps (AnyDesk, TeamViewer and similar)", remote.isEmpty() ? Status.OK : Status.WARN,
                remote.isEmpty() ? "None of the common ones is installed." : "Installed: " + remote.size() + ". Scammers ask victims to install these to take over the phone. Uninstall any you did not install yourself."));
        return out;
    }

    public static List<String> installedRemoteApps(PackageManager pm) {
        List<String> found = new ArrayList<>();
        for (String pkg : RemoteApps.LIST) {
            try { pm.getPackageInfo(pkg, 0); found.add(pkg); } catch (PackageManager.NameNotFoundException ignored) { }
        }
        return found;
    }
}
