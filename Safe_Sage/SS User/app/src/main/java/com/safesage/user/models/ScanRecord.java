package com.safesage.user.models;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;

public class ScanRecord {
    public String id, type, preview, level, category, persona, scanId, verdict, confidence, status;
    public List<String> evidence = new ArrayList<>();
    public int score;
    public boolean saved;
    public List<String> warnings = new ArrayList<>();
    public Date createdAt = new Date();
}
