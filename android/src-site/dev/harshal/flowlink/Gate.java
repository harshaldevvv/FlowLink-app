package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;

import org.json.JSONObject;


/**
 * Website build: free download, 14-day trial, then a license key. Once the trial ends,
 * FlowLink is locked until a license key is activated; files, devices and settings are never touched.
 */
final class Gate {
    private Gate() { }

    private static final String BUY_URL = "https://flowlink.harshal.dev/#pricing";

    static final boolean REMOTE_UI = LicenseConfig.REMOTE_UI;
    /** The free trial starts in the app, no card. */
    static final boolean LOCAL_TRIAL = true;

    static void openTrial(Activity a) {
        Actions.openUrl(a, BUY_URL);
    }
    static final String RELAY_URL = LicenseConfig.RELAY_URL;
    static final String LICENSE_PUBKEY = LicenseConfig.LICENSE_PUBKEY;

    static JSONObject relayLicense(Context c) {
        return Key.relayLicense(c);
    }

    /** Activated with a key on this phone, or signed in to an account that has a plan. */
    private static boolean licensed(Context c) {
        return Key.activated(c) || Account.lifetime(c) || Account.remoteToken(c) != null;
    }

    static boolean paid(Context c) {
        return licensed(c);
    }

    static boolean canSend(Context c) {
        return paid(c) || Trial.daysLeft(c) > 0;
    }

    static void blocked(Hub hub) {
        hub.toast("FlowLink is locked. Open FlowLink to unlock it.");
    }

    static void refresh(Context c, Runnable changed) {
        Key.refresh(c, changed);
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
        LinearLayout lifetime = Ui.card(a);
        Prices local = Prices.of(a);
        String old = local.show(local.was);
        android.text.SpannableString price = new android.text.SpannableString("Lifetime · " + old + " " + local.show(local.lifetime));
        int was = price.toString().indexOf(old);
        price.setSpan(new android.text.style.StrikethroughSpan(), was, was + old.length(), 0);
        android.widget.TextView title = Ui.title(a, "");
        title.setText(price);
        lifetime.addView(title);
        lifetime.addView(Ui.body(a, local.show(local.was - local.lifetime) + " launch discount"), Ui.below(a, 4));
        lifetime.addView(Ui.body(a, "One payment. Sync between your devices on your local network."), Ui.below(a, 4));
        lifetime.addView(Ui.button(a, "Buy Lifetime", Ui.PRIMARY, v -> {
            Analytics.click(a, "buy_lifetime", "paywall");
            Actions.openUrl(a, BUY_URL);
        }), Ui.below(a, 12));
        into.addView(lifetime);

        // Always shown; it can only be bought once Remote is on sale.
        LinearLayout remote = Ui.card(a);
        remote.addView(Ui.title(a, "Remote · " + local.show(local.year) + " a year"));
        remote.addView(Ui.body(a, "Sync over the internet for one year. Includes Lifetime."), Ui.below(a, 4));
        // The website sells Remote: the button opens the pricing page.
        remote.addView(Ui.button(a, "Get Remote for a year", Ui.PRIMARY, v -> {
            Analytics.click(a, "buy_yearly", "paywall");
            Actions.openUrl(a, BUY_URL);
        }), Ui.below(a, 12));
        into.addView(remote, Ui.below(a, 12));

        LinearLayout account = Ui.card(a);
        account.addView(Ui.title(a, "Sign in"));
        if (Account.signedIn(a))
            account.addView(Ui.body(a, "Signed in as " + Account.email(a) + ". No plan on this account yet."), Ui.below(a, 4));
        account.addView(Ui.button(a, "Sign in", Ui.SOFT, v -> Actions.signIn(a, () -> {
            if (paid(a)) unlocked.run();
        })), Ui.wrap(a, 10));
        into.addView(account, Ui.below(a, 12));

        LinearLayout enter = Ui.card(a);
        enter.addView(Ui.title(a, "License key"));
        Key.form(a, enter, "License key", null, "paywall", unlocked);
        into.addView(enter, Ui.below(a, 12));
        into.addView(Actions.scanCard(a), Ui.below(a, 12));
    }

    /** The License card, followed by Remote sync in builds that turn it on. */
    static View settingsCard(Activity a, Runnable changed) {
        LinearLayout all = Ui.column(a);
        all.addView(licenseCard(a, changed));
        all.addView(remoteCard(a, changed), Ui.below(a, 12));
        return all;
    }

    private static View licenseCard(Activity a, Runnable changed) {
        LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "License"));
        if (Key.activated(a)) {
            String key = Key.value(a);
            card.addView(Ui.body(a, "✓ Licensed, key ending …" + key.substring(Math.max(0, key.length() - 4))), Ui.below(a, 4));
            Button remove = Ui.button(a, "Remove this device", Ui.QUIET, null);
            remove.setOnClickListener(v -> Key.remove(a, remove, changed));
            card.addView(remove, Ui.wrap(a, 10));
            boolean subscription = relayLicense(a) != null;
            card.addView(Ui.button(a, subscription ? "Manage or cancel subscription" : "Request a refund", Ui.QUIET,
                    v -> Actions.openUrl(a, "https://flowlink.harshal.dev/" + (subscription ? "manage" : "refund"))), Ui.wrap(a, 4));
            return card;
        }
        if (licensed(a)) {
            card.addView(Ui.body(a, (Account.lifetime(a) ? "✓ Lifetime" : "✓ Remote subscription") + ", from your FlowLink account"), Ui.below(a, 4));
            return card;
        }
        int days = Trial.daysLeft(a);
        if (Key.saved(a))
            card.addView(Ui.body(a, "Connect to the internet so FlowLink can confirm your license."), Ui.below(a, 4));
        card.addView(Ui.body(a, (days > 0 ? "Trial: " + days + (days == 1 ? " day" : " days") + " left. FlowLink is locked after the trial. "
                : "FlowLink is locked until you enter a license key. ") +
                "One license works on 5 devices."),
                Ui.below(a, 4));
        Key.form(a, card, "License key", "Buy a license", "settings", changed);
        card.addView(Ui.button(a, "Manage or cancel subscription", Ui.QUIET,
                v -> Actions.openUrl(a, "https://flowlink.harshal.dev/manage")), Ui.wrap(a, 4));
        return card;
    }

    private static View remoteCard(Activity a, Runnable changed) {
        LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "Remote sync"));
        // Remote is tied to a signed-in account; only the relay knows whether its subscription is active.
        card.addView(Ui.body(a, "Sync on different networks. " + Prices.of(a).show(Prices.of(a).year) + " a year. " +
                "Needs an account: sign in, then activate your key."), Ui.below(a, 4));
        Actions.remoteSwitch(a, card);
        if (Hub.get(a).longCrypto() == null) card.addView(Actions.longKeyButton(a), Ui.wrap(a, 4));
                // Also shown to subscribers: after a subscription ends, a new key must still be enterable.
        if (licensed(a)) Key.form(a, card, relayLicense(a) == null ? "Remote license key" : "Replace Remote license key",
                "Get FlowLink Remote", "settings", changed);
        else card.addView(Ui.button(a, "Get FlowLink Remote", Ui.SOFT, v -> Actions.openUrl(a, BUY_URL)), Ui.wrap(a, 10));
        return card;
    }
}
