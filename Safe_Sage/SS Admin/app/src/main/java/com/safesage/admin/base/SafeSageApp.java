package com.safesage.admin.base;

import android.app.Application;

import com.safesage.admin.security.AppCheckHelper;

import androidx.appcompat.app.AppCompatDelegate;

import com.safesage.admin.utils.Prefs;

public class SafeSageApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        AppCheckHelper.install(this);
        AppCompatDelegate.setDefaultNightMode(Prefs.dark(this)
                ? AppCompatDelegate.MODE_NIGHT_YES : AppCompatDelegate.MODE_NIGHT_NO);
    }
}
