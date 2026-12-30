package com.safesage.user.models;

public class ChatMsg {
    public final boolean mine;
    public final String text;
    public ChatMsg(boolean mine, String text) { this.mine = mine; this.text = text; }
}
