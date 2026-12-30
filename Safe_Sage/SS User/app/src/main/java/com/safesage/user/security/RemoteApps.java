package com.safesage.user.security;

import java.util.Arrays;
import java.util.List;

/** Remote-control apps that scammers ask victims to install. Keep in sync with <queries> in the manifest (check_manifest.py enforces it). */
public final class RemoteApps {
    private RemoteApps() {}

    public static final List<String> LIST = Arrays.asList(
            "com.anydesk.anydeskandroid", "com.teamviewer.quicksupport.market", "com.teamviewer.teamviewer.market.mobile",
            "com.carriez.flutter_hbb", "com.sand.airdroid", "com.koushikdutta.vysor");
}
