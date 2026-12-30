package com.safesage.admin.fragments;

import com.safesage.admin.base.ListFragment;
import com.safesage.admin.models.Row;
import com.safesage.admin.repositories.Session;

import java.util.ArrayList;
import java.util.List;

public class MoreFragment extends ListFragment {
    @Override protected String title() { return "More"; }
    @Override protected boolean hasBack() { return false; }

    @Override
    protected void load() {
        List<Row> rows = new ArrayList<>();
        rows.add(Row.item("Complaints & abuse reports", "Review and resolve user complaints").click(() -> push(new ComplaintsFragment())));
        if (Session.isAdmin()) {
            rows.add(Row.item("Analytics & AI usage", "Anonymous trends, AI requests and errors").click(() -> push(new AnalyticsFragment())));
            rows.add(Row.item("Announcements", "Publish safety alerts and awareness tips").click(() -> push(new NoticesFragment())));
            rows.add(Row.item("App configuration", "Feature flags, maintenance mode, risk thresholds").click(() -> push(new ConfigFragment())));
            rows.add(Row.item("Audit log", "Every sensitive admin action").click(() -> push(new AuditFragment())));
            rows.add(Row.item("Staff", "Admins and moderators").click(() -> push(new AdminsFragment())));
        }
        rows.add(Row.item("My admin profile", "Account, theme and secure log out").click(() -> push(new AdminProfileFragment())));
        show(rows, "");
    }
}
