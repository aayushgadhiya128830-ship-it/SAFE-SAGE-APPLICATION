package com.safesage.user.fragments;

import com.google.android.gms.tasks.Tasks;
import com.google.firebase.Timestamp;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.auth.FirebaseUser;
import com.google.firebase.firestore.DocumentSnapshot;
import com.google.firebase.firestore.FieldValue;
import com.google.firebase.firestore.FirebaseFirestore;
import com.google.firebase.firestore.QuerySnapshot;
import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.repositories.FamilyRepository;
import com.safesage.user.utils.Dialogs;
import com.safesage.user.utils.UiUtil;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Family Guard Circle: my guardians, invitations to me, SOS alerts sent to me. */
public class FamilyFragment extends ListFragment {
    private final FirebaseFirestore db = FirebaseFirestore.getInstance();

    @Override protected String title() { return "Family Guard"; }
    @Override protected String actionLabel() { return "+ Guardian"; }

    @Override
    protected void onAction() {
        Dialogs.form(requireContext(), "Add a guardian", new String[]{"Guardian's SafeSage email"},
                new int[]{Dialogs.EMAIL}, "Invite", v ->
                FamilyRepository.addGuardian(v[0], new FamilyRepository.Result() {
                    @Override public void ok(String m) { toast(m); reload(); }
                    @Override public void fail(String m) { toast(m); }
                }));
    }

    @Override
    protected void load() {
        final FirebaseUser me = FirebaseAuth.getInstance().getCurrentUser();
        if (me == null || me.getEmail() == null) { fail("Please log in again"); return; }
        final String myEmail = me.getEmail().toLowerCase(Locale.ROOT);

        Tasks.whenAllSuccess(
                db.collection("familyLinks").whereEqualTo("ownerUid", me.getUid()).get(),
                db.collection("familyLinks").whereEqualTo("guardianEmail", myEmail).get(),
                db.collection("emergencyAlerts").whereArrayContains("guardianUids", me.getUid()).get())
                .addOnSuccessListener(results -> {
                    QuerySnapshot mine = (QuerySnapshot) results.get(0);
                    QuerySnapshot invites = (QuerySnapshot) results.get(1);
                    QuerySnapshot alerts = (QuerySnapshot) results.get(2);
                    List<Row> rows = new ArrayList<>();

                    rows.add(Row.section("Need help?"));
                    rows.add(Row.item("Send SOS to my guardians", "They get the scam category only - never your messages")
                            .tag("SOS", R.color.skeu_red).click(this::chooseSos));

                    boolean anyAlert = false;
                    for (DocumentSnapshot d : alerts.getDocuments()) {
                        if (!anyAlert) { rows.add(Row.section("Alerts from people you guard")); anyAlert = true; }
                        rows.add(alertRow(d, me.getUid()));
                    }
                    boolean anyInvite = false;
                    for (DocumentSnapshot d : invites.getDocuments()) {
                        if ("accepted".equals(d.getString("status"))) continue;
                        if (!anyInvite) { rows.add(Row.section("Invitations to you")); anyInvite = true; }
                        rows.add(inviteRow(d, me.getUid()));
                    }
                    rows.add(Row.section("My guardians"));
                    if (mine.isEmpty()) rows.add(Row.item("No guardians yet", "Tap + Guardian to invite a trusted person."));
                    for (DocumentSnapshot d : mine.getDocuments()) rows.add(guardianRow(d));
                    show(rows, "");
                })
                .addOnFailureListener(e -> fail("Could not load Family Guard"));
    }

    private void chooseSos() {
        final String[] cats = {"Digital-arrest / fake authority", "UPI / QR fraud", "OTP / bank fraud",
                "Investment / job fraud", "Other scam"};
        Dialogs.choose(requireContext(), "What is happening?", cats, which ->
                FamilyRepository.sendSos(cats[which], new FamilyRepository.Result() {
                    @Override public void ok(String m) { toast(m); }
                    @Override public void fail(String m) { toast(m); }
                }));
    }

    private Row alertRow(final DocumentSnapshot d, final String myUid) {
        Timestamp t = d.getTimestamp("createdAt");
        List<?> acks = (List<?>) d.get("ackBy");
        boolean acked = acks != null && acks.contains(myUid);
        String when = t == null ? "" : UiUtil.when(t.toDate());
        return Row.item(d.getString("ownerEmail") + " needs help", d.getString("category") + (when.isEmpty() ? "" : " \u00B7 " + when))
                .tag(acked ? "ACKNOWLEDGED" : "NEW", acked ? R.color.skeu_green : R.color.skeu_red)
                .click(() -> {
                    if (acked) { toast("Already acknowledged. Call them now."); return; }
                    Dialogs.confirm(requireContext(), "Acknowledge alert?",
                            "Let them know you saw it, then call them right away.", "Acknowledge", () ->
                            d.getReference().update("ackBy", FieldValue.arrayUnion(myUid))
                                    .addOnSuccessListener(x -> { toast("Acknowledged"); reload(); })
                                    .addOnFailureListener(e -> toast("Could not update")));
                });
    }

    private Row inviteRow(final DocumentSnapshot d, final String myUid) {
        return Row.item(d.getString("ownerEmail") + " wants you as a guardian",
                "You will receive their SOS alerts (category only).")
                .tag("PENDING", R.color.skeu_amber)
                .click(() -> Dialogs.choose(requireContext(), "Invitation", new String[]{"Accept", "Decline"}, which -> {
                    if (which == 0) {
                        java.util.Map<String, Object> m = new java.util.HashMap<>();
                        m.put("status", "accepted");
                        m.put("guardianUid", myUid);
                        d.getReference().update(m)
                                .addOnSuccessListener(x -> { toast("You are now a guardian"); reload(); })
                                .addOnFailureListener(e -> toast("Could not accept"));
                    } else {
                        d.getReference().delete().addOnSuccessListener(x -> reload());
                    }
                }));
    }

    private Row guardianRow(final DocumentSnapshot d) {
        boolean ok = "accepted".equals(d.getString("status"));
        return Row.item(d.getString("guardianEmail"), "Tap to remove")
                .tag(ok ? "ACTIVE" : "PENDING", ok ? R.color.skeu_green : R.color.skeu_amber)
                .click(() -> Dialogs.confirm(requireContext(), "Remove guardian?", d.getString("guardianEmail"),
                        "Remove", () -> d.getReference().delete().addOnSuccessListener(x -> reload())));
    }
}
