package com.safesage.user.security;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/** Local-only storage of hashed Safe Words. Words never leave the device. */
public final class SafeWordStore {
    private SafeWordStore() {}

    private static SharedPreferences p(Context c) {
        return c.getSharedPreferences("safeword_store", Context.MODE_PRIVATE);
    }

    private static JSONArray read(Context c) {
        try { String v = SecureStore.get(c, "safeword_store", "entries"); return new JSONArray(v == null ? "[]" : v); }
        catch (Exception e) { return new JSONArray(); }
    }

    public static List<String> labels(Context c) {
        List<String> out = new ArrayList<>();
        JSONArray a = read(c);
        for (int i = 0; i < a.length(); i++) out.add(a.optJSONObject(i).optString("label"));
        return out;
    }

    public static boolean add(Context c, String label, String word) {
        if (label == null || label.trim().isEmpty() || SafeWordCrypto.normalize(word).length() < 3) return false;
        try {
            String salt = SafeWordCrypto.newSaltHex();
            JSONObject o = new JSONObject();
            o.put("label", label.trim());
            o.put("salt", salt);
            o.put("hash", SafeWordCrypto.hash(word, salt));
            JSONArray a = read(c);
            a.put(o);
            SecureStore.put(c, "safeword_store", "entries", a.toString());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static void remove(Context c, int index) {
        JSONArray a = read(c);
        JSONArray out = new JSONArray();
        for (int i = 0; i < a.length(); i++) if (i != index) out.put(a.opt(i));
        SecureStore.put(c, "safeword_store", "entries", out.toString());
    }

    /** Returns the label of the matching person, or null when nothing matches. */
    public static String match(Context c, String spoken) {
        JSONArray a = read(c);
        for (int i = 0; i < a.length(); i++) {
            JSONObject o = a.optJSONObject(i);
            if (o != null && SafeWordCrypto.verify(spoken, o.optString("salt"), o.optString("hash")))
                return o.optString("label");
        }
        return null;
    }
}
