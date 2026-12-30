package com.safesage.user.security;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/** Trusted people to call in an emergency. Stored on this phone only. */
public final class TrustedContacts {
    private TrustedContacts() {}

    public static final class Contact {
        public final String name, number;
        Contact(String n, String num) { name = n; number = num; }
    }

    private static SharedPreferences p(Context c) {
        return c.getSharedPreferences("trusted_contacts", Context.MODE_PRIVATE);
    }

    private static JSONArray read(Context c) {
        try { String v = SecureStore.get(c, "trusted_contacts", "list"); return new JSONArray(v == null ? "[]" : v); }
        catch (Exception e) { return new JSONArray(); }
    }

    public static List<Contact> list(Context c) {
        List<Contact> out = new ArrayList<>();
        JSONArray a = read(c);
        for (int i = 0; i < a.length(); i++) {
            JSONObject o = a.optJSONObject(i);
            if (o != null) out.add(new Contact(o.optString("name"), o.optString("number")));
        }
        return out;
    }

    public static boolean isValidNumber(String n) {
        return n != null && n.trim().matches("\\+?[0-9 \\-]{7,16}");
    }

    public static boolean add(Context c, String name, String number) {
        if (name == null || name.trim().isEmpty() || !isValidNumber(number)) return false;
        JSONArray a = read(c);
        if (a.length() >= 6) return false;
        try {
            a.put(new JSONObject().put("name", name.trim()).put("number", number.trim()));
            SecureStore.put(c, "trusted_contacts", "list", a.toString());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public static void remove(Context c, int index) {
        JSONArray a = read(c);
        JSONArray out = new JSONArray();
        for (int i = 0; i < a.length(); i++) if (i != index) out.put(a.opt(i));
        SecureStore.put(c, "trusted_contacts", "list", out.toString());
    }
}
