package com.safesage.admin.models;

/** Generic list row used by every list screen. */
public class Row {
    public static final int ITEM = 0, SECTION = 1;

    public int type = ITEM;
    public String title = "", subtitle = "", tag = "";
    public int tagColor;               // color resource id
    public Runnable onClick, onLong;

    public static Row section(String title) {
        Row r = new Row();
        r.type = SECTION;
        r.title = title;
        return r;
    }

    public static Row item(String title, String subtitle) {
        Row r = new Row();
        r.title = title == null ? "" : title;
        r.subtitle = subtitle == null ? "" : subtitle;
        return r;
    }

    public Row tag(String tag, int colorRes) { this.tag = tag; this.tagColor = colorRes; return this; }
    public Row click(Runnable r) { this.onClick = r; return this; }
    public Row longClick(Runnable r) { this.onLong = r; return this; }
}
