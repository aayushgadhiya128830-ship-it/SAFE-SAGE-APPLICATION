package com.safesage.user.fragments;

import android.content.Intent;
import android.net.Uri;

import com.safesage.user.R;
import com.safesage.user.base.ListFragment;
import com.safesage.user.models.Row;
import com.safesage.user.security.TrustedContacts;
import com.safesage.user.utils.Dialogs;

import java.util.ArrayList;
import java.util.List;

/** Trusted people for one-tap calling during a scam. Stored on this phone only. */
public class TrustedContactsFragment extends ListFragment {
    @Override protected String title() { return "Trusted contacts"; }
    @Override protected String actionLabel() { return "+ Add"; }

    @Override
    protected void onAction() {
        Dialogs.form(requireContext(), "Add trusted contact", new String[]{"Name (e.g. Dad)", "Phone number"},
                new int[]{Dialogs.TEXT, Dialogs.TEXT}, "Save", v -> {
                    if (TrustedContacts.add(requireContext(), v[0], v[1])) { toast("Saved on this phone"); reload(); }
                    else Dialogs.message(requireContext(), "Not saved",
                            "Enter a name and a valid phone number. You can save up to 6 contacts.");
                });
    }

    @Override
    protected void load() {
        List<Row> rows = new ArrayList<>();
        final List<TrustedContacts.Contact> list = TrustedContacts.list(requireContext());
        for (int i = 0; i < list.size(); i++) {
            final int idx = i;
            final TrustedContacts.Contact c = list.get(i);
            rows.add(Row.item(c.name, c.number + "  (tap to call, long-press to delete)")
                    .tag("CALL", R.color.skeu_green)
                    .click(() -> startActivity(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(c.number)))))
                    .longClick(() -> Dialogs.confirm(requireContext(), "Delete contact?", c.name, "Delete", () -> {
                        TrustedContacts.remove(requireContext(), idx);
                        reload();
                    })));
        }
        show(rows, "No trusted contacts yet. Tap + Add and save people you can call when a scam call arrives.");
    }
}
