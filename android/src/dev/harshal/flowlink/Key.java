package dev.harshal.flowlink;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;

import org.json.JSONObject;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

/** A license key on this phone: entered by hand or scanned from the computer. Used by both builds. */
final class Key {
    private Key() { }

    private static final AtomicBoolean RENEWING = new AtomicBoolean();

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences("license", Context.MODE_PRIVATE);
    }

    /** Works offline. */
    static boolean activated(Context c) {
        return Licensing.valid(c, prefs(c).getString("receipt", null)) != null;
    }

    /** True while a key is saved, even one that needs to be confirmed online again. */
    static boolean saved(Context c) {
        return prefs(c).contains("key");
    }

    static String value(Context c) {
        return prefs(c).getString("key", "");
    }

    /** The key of a Remote subscription for the relay, or null (a Lifetime key is never sent there). */
    static JSONObject relayLicense(Context c) {
        Receipt r = Licensing.valid(c, prefs(c).getString("receipt", null));
        if (r == null || !r.plan.equals("remote")) return null;
        try {
            return new JSONObject().put("kind", "dodo").put("key", value(c));
        } catch (org.json.JSONException e) {
            return null;
        }
    }

    /**
     * Renews the key's receipt when it is due, and adds a key activated before signing in to the account
     * (in the background, once: see Account.linkLicense).
     */
    static void refresh(Context c, Runnable changed) {
        String key = prefs(c).getString("key", null);
        if (key == null) return;
        Context app = c.getApplicationContext();
        Hub hub = Hub.get(c);
        if (Licensing.due(app, prefs(app).getString("receipt", null)) && RENEWING.compareAndSet(false, true)) {
            hub.pool.execute(() -> {
                try {
                    renew(app, key, changed);
                } finally {
                    RENEWING.set(false);
                }
            });
        }
        if (activated(c) && Account.signedIn(c)) hub.pool.execute(() -> Account.linkLicense(app, "dodo", key));
    }

    /** Removes the license only when the server says the key is invalid. Blocks. */
    private static void renew(Context app, String key, Runnable changed) {
        SharedPreferences.Editor e = prefs(app).edit();
        try {
            String[] result = Licensing.activate(app, key);
            e.putString("receipt", result[0]).putBoolean("remote", result[1].equals("remote"));
        } catch (Account.Refused refused) {
            if (!refused.error.equals("license_invalid")) return;
            e.remove("key").remove("receipt").remove("remote");
        } catch (IOException offline) {
            return;
        }
        if (!key.equals(prefs(app).getString("key", null))) return; // removed or replaced meanwhile
        e.commit();
        Hub hub = Hub.get(app);
        hub.remoteChanged();
        hub.changed();
        if (changed != null) hub.main.post(changed);
    }

    /** Activates a key and saves it. Blocks. */
    private static void save(Context app, String key) throws Exception {
        String[] result = Licensing.activate(app, key); // {receipt, plan, licenseKeyId, email}
        if (!prefs(app).edit().putString("key", key).putString("receipt", result[0])
                .putBoolean("remote", result[1].equals("remote")).commit())
            throw new IOException("Activated, but it could not be saved. Free some storage and try again.");
        Hub hub = Hub.get(app);
        hub.pool.execute(() -> Account.linkLicense(app, "dodo", key)); // signed in: the key joins the account
        hub.remoteChanged();
        Analytics.identify(app, result[3].isEmpty() ? null : result[3], result[2].isEmpty() ? null : result[2], null, null);
        Analytics.feature(app, "license_activated");
        hub.log("License activated");
    }

    /** Activates the key that came with a pairing code, unless this phone already has one. Blocks. */
    static void pair(Context c, String key) {
        if (key.isEmpty() || activated(c)) return;
        Context app = c.getApplicationContext();
        Hub hub = Hub.get(app);
        try {
            save(app, key);
            hub.changed();
            hub.toast("FlowLink is activated.");
        } catch (Exception e) {
            hub.toast(e.getMessage());
        }
    }

    /** A key field with an Activate button. buy adds a link to the website's checkout (website build only). */
    static void form(Activity a, LinearLayout card, String hint, String buy, String screen, Runnable changed) {
        EditText field = Ui.field(a, hint);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        field.setTypeface(Typeface.MONOSPACE);
        field.setId(android.R.id.input); // a half-typed key survives a rotation
        field.setContentDescription(hint);
        card.addView(field, Ui.below(a, 12));
        LinearLayout buttons = Ui.row(a);
        Button activate = Ui.button(a, "Activate", Ui.PRIMARY, null);
        activate.setOnClickListener(v -> {
            Analytics.click(a, "activate_key", screen);
            activate(a, field.getText().toString().trim(), activate, changed);
        });
        buttons.addView(activate);
        if (buy != null)
            buttons.addView(Ui.button(a, buy, Ui.QUIET, v -> Actions.openUrl(a, "https://flowlink.harshal.dev/#pricing")));
        card.addView(buttons, Ui.below(a, 10));
    }

    private static void activate(Activity a, String key, Button button, Runnable changed) {
        Hub hub = Hub.get(a);
        if (key.isEmpty()) {
            hub.toast("Enter your license key");
            return;
        }
        button.setEnabled(false); // one activation per tap: each one uses up a device slot
        button.setText("Activating…");
        Context app = a.getApplicationContext();
        hub.pool.execute(() -> {
            boolean ok = false;
            try {
                save(app, key);
                ok = true;
                hub.toast("FlowLink is activated. Thank you!");
            } catch (Exception e) {
                hub.toast(e.getMessage());
            }
            boolean activated = ok;
            hub.main.post(() -> {
                if (activated) {
                    if (changed != null) changed.run();
                } else {
                    button.setEnabled(true);
                    button.setText("Activate");
                }
            });
        });
    }

    /** Frees this phone's slot, then forgets the key. */
    static void remove(Activity a, Button button, Runnable changed) {
        Hub hub = Hub.get(a);
        String key = value(a);
        button.setEnabled(false);
        hub.pool.execute(() -> {
            try {
                Licensing.release(a, key);
                prefs(a).edit().remove("key").remove("receipt").remove("remote").commit();
                hub.remoteChanged();
                hub.toast("License removed from this device.");
                if (changed != null) hub.main.post(changed);
            } catch (IOException e) {
                hub.toast(e.getMessage());
                hub.main.post(() -> button.setEnabled(true));
            }
        });
    }
}
