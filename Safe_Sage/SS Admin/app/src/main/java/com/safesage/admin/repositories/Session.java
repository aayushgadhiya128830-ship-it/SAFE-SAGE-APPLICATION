package com.safesage.admin.repositories;

/** Staff role of the signed-in user (loaded from the admins collection). */
public final class Session {
    private Session() {}

    public static volatile String role = "";

    public static boolean isAdmin() { return "admin".equals(role); }
    public static boolean isStaff() { return "admin".equals(role) || "moderator".equals(role); }
}
