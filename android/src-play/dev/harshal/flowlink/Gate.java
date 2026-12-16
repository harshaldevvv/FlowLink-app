package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.view.View;
import android.widget.LinearLayout;

import org.json.JSONObject;

/**
 * Google Play build: free to download, 14-day trial, then a Lifetime purchase or a Remote subscription
 * through Google Play Billing (Billing.java). Once the trial ends, FlowLink is locked until one is bought;
 * files, devices and settings are never touched.
 */
final class Gate {
    private Gate() { }

    static final boolean REMOTE_UI = PlayConfig.REMOTE_UI;
    /** Google Play builds keep the in-app trial: Play does not allow sending people to another checkout. */
    static final boolean LOCAL_TRIAL = true;

    static void openTrial(Activity a) { }
    static final String RELAY_URL = PlayConfig.RELAY_URL;
    static final String LICENSE_PUBKEY = PlayConfig.LICENSE_PUBKEY;

    /** This phone's own Remote subscription for the relay, or null (Lifetime and trial). */
    static JSONObject relayLicense(Context c) {
        String token = Billing.remoteToken(c);
        try {
            return token == null ? Key.relayLicense(c) : Remote.license(token);
        } catch (org.json.JSONException e) {
            return null;
        }
    }

    static boolean paid(Context c) {
        return Billing.lifetime(c) || Billing.remote(c) || Key.activated(c)
                || Account.lifetime(c) || Account.remoteToken(c) != null;
    }

    static boolean canSend(Context c) {
        return paid(c) || Trial.daysLeft(c) > 0;
    }

    static void blocked(Hub hub) {
        hub.toast("FlowLink is locked. Open FlowLink to unlock it.");
    }

    static void refresh(Context c, Runnable changed) {
        Key.refresh(c, changed);
        boolean before = paid(c);
        Billing.refresh(c, answered -> {
            if (changed != null && paid(c) != before) changed.run();
        });
    }

    /** The license key that came with a pairing code. Blocks. */
    static void pairLicense(Context c, String key) {
        Key.pair(c, key);
    }

    static String newKey(Context c) {
        return Crypto.generateLong(); // one strong key for everyone, so Remote never needs a second step
    }

    static View homeBanner(Activity a) {
        if (paid(a)) return null;
        int days = Trial.daysLeft(a);
        if (days <= 0) return null;
        LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "Trial: " + days + (days == 1 ? " day left" : " days left")));
        card.addView(Ui.body(a, "After your trial ends, FlowLink is locked until you buy it."), Ui.below(a, 4));
        card.addView(Ui.button(a, "See plans", Ui.SOFT,
                v -> a.startActivity(new Intent(a, OnboardingActivity.class).putExtra("paywall", "home"))), Ui.wrap(a, 10));
        return card;
    }

    static void paywall(Activity a, LinearLayout into, Runnable unlocked) {
        Billing.paywall(a, into, unlocked);
        LinearLayout enter = Ui.card(a);
        enter.addView(Ui.title(a, "License key"));
        Key.form(a, enter, "License key", null, "paywall", unlocked);
        into.addView(enter, Ui.below(a, 12));
        into.addView(Actions.scanCard(a), Ui.below(a, 12));
    }

    /** The Plan card, followed by Remote sync in builds that turn it on. */
    static View settingsCard(Activity a, Runnable changed) {
        LinearLayout all = Ui.column(a);
        LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "Plan"));
        int days = Trial.daysLeft(a);
        boolean lifetime = Billing.lifetime(a) || Account.lifetime(a);
        String key = Key.value(a);
        String plan = Billing.lifetime(a) ? "✓ Lifetime" : Account.lifetime(a) ? "✓ Lifetime, from your FlowLink account"
                : Key.activated(a) ? "✓ Licensed, key ending …" + key.substring(Math.max(0, key.length() - 4))
                : Billing.remote(a) ? "✓ Remote subscription"
                : Account.remoteToken(a) != null ? "✓ Remote subscription, from your FlowLink account"
                : days > 0 ? "Trial: " + days + (days == 1 ? " day left" : " days left") : "Locked";
        card.addView(Ui.body(a, plan), Ui.below(a, 4));
        if (Key.activated(a)) {
            android.widget.Button remove = Ui.button(a, "Remove this device", Ui.QUIET, null);
            remove.setOnClickListener(v -> Key.remove(a, remove, changed));
            card.addView(remove, Ui.wrap(a, 10));
        }
        if (!paid(a)) Key.form(a, card, "License key", null, "settings", changed);
        if (!lifetime && !Key.activated(a))
            card.addView(Ui.button(a, "See plans", Ui.SOFT,
                    v -> a.startActivity(new Intent(a, OnboardingActivity.class).putExtra("paywall", "settings"))), Ui.wrap(a, 10));
        card.addView(Ui.button(a, "Restore purchases", Ui.QUIET, v -> {
            Analytics.click(a, "restore", "settings");
            Billing.refresh(a, answered -> {
                Hub.get(a).toast(!answered ? "Google Play did not answer. Try again."
                        : paid(a) ? "Your purchase is restored." : "No purchase was found for this Google account.");
                changed.run();
            });
        }), Ui.wrap(a, 4));
        all.addView(card);
        if (PlayConfig.REMOTE_UI) all.addView(Remote.card(a), Ui.below(a, 12));
        return all;
    }
}
