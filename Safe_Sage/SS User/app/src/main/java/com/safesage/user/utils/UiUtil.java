package com.safesage.user.utils;

import android.text.format.DateFormat;

import com.safesage.user.R;
import com.safesage.user.risk.RiskLevel;
import com.safesage.user.risk.RiskResult;

import java.util.Date;

public final class UiUtil {
    private UiUtil() {}

    public static int levelColor(RiskLevel l) {
        switch (l) {
            case LOW: return R.color.skeu_green;
            case MEDIUM: return R.color.skeu_amber;
            case HIGH: return R.color.skeu_red;
            default: return R.color.skeu_red_dark;
        }
    }

    public static int verdictColor(RiskResult.Verdict v, RiskLevel l) {
        switch (v) {
            case CONFIRMED_THREAT: return R.color.skeu_red_dark;
            case SUSPICIOUS: return levelColor(l == RiskLevel.LOW ? RiskLevel.MEDIUM : l);
            case NO_INDICATORS: return R.color.skeu_teal;      // deliberately NOT green: "no indicators" is not "safe"
            case SCAN_FAILED: return R.color.skeu_amber;
            default: return R.color.skeu_slate;                // inconclusive
        }
    }

    public static String whenSec(long millis) {
        return DateFormat.format("dd MMM yyyy HH:mm:ss", new Date(millis)).toString();
    }

    public static String when(Date d) {
        return DateFormat.format("dd MMM yyyy, HH:mm", d).toString();
    }
}
