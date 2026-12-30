package com.safesage.user.fragments;

import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.repositories.AppConfig;

import java.util.ArrayList;
import java.util.List;

/** Hub for every other module. */
public class MoreFragment extends ListFragment {
    @Override protected String title() { return "More"; }
    @Override protected boolean hasBack() { return false; }

    @Override
    protected void load() {
        List<Row> rows = new ArrayList<>();
        rows.add(Row.item("Scan history", "Past checks, search and delete").click(() -> push(new HistoryFragment())));
        if (AppConfig.familyEnabled)
            rows.add(Row.item("Family Guard Circle", "Guardians, invitations and SOS alerts").click(() -> push(new FamilyFragment())));
        rows.add(Row.item("Safe Words", "Verify callers who claim to be family").click(() -> push(new SafeWordsFragment())));
        if (AppConfig.radarEnabled)
            rows.add(Row.item("Community Scam Radar", "Verified scam reports and report a scam").click(() -> push(new RadarFragment())));
        rows.add(Row.item("Scam Library", "How 15 common scams work and what to do").click(() -> push(new LibraryFragment())));
        rows.add(Row.item("Scam Academy", "Quizzes, XP and badges").click(() -> push(new AcademyFragment())));
        rows.add(Row.item("Security check-up", "12-point self check of your digital safety").click(() -> push(new SecurityCheckFragment())));
        rows.add(Row.item("Incident log", "Record a scam and get a complaint draft").click(() -> push(new IncidentsFragment())));
        rows.add(Row.item("Trusted contacts", "People to call in an emergency").click(() -> push(new TrustedContactsFragment())));
        rows.add(Row.item("My fraud exposure report", "Your threat summary and chart").click(() -> push(new FraudReportFragment())));
        rows.add(Row.item("Alerts & tips", "Announcements from SafeSage").click(() -> push(new NotificationsFragment())));
        rows.add(Row.item("Offline safety vault", "Rules, helplines and steps without internet").click(() -> push(new OfflineFragment())));
        rows.add(Row.item("Profile & privacy", "Settings, export, complaints, account").click(() -> push(new ProfileFragment())));
        show(rows, "");
    }
}
