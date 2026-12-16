package dev.harshal.flowlink;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/**
 * The computer's "Add a phone" QR code lands here: flowlink://pair?k=SYNCKEY&amp;l=LICENSEKEY. Anyone can open such a
 * link, and joining someone else's key would send them this phone's clipboard, so nothing happens without a yes.
 * Nothing from the link is logged.
 */
public class PairActivity extends Activity {
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(Ui.themed(base));
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Hub hub = Hub.get(this);
        Uri uri = getIntent().getData();
        String key = uri == null ? null : uri.getQueryParameter("k");
        String license = uri == null ? null : uri.getQueryParameter("l");
        if (key == null || !key.matches("[A-Z0-9]{8,64}")) {
            hub.toast("That pairing code is not valid. Show a new one on your computer.");
            finish();
            return;
        }
        String licenseKey = license != null && license.matches("[A-Za-z0-9_-]{1,100}") ? license : "";
        String t = uri.getQueryParameter("t"), v = uri.getQueryParameter("v");
        boolean signsIn = t != null && v != null && t.matches("[A-Za-z0-9_-]{16,128}") && v.matches("[A-Za-z0-9_-]{43,128}");
        String ticket = signsIn ? t : "", verifier = signsIn ? v : "";
        boolean replaces = !hub.key().isEmpty() && !Crypto.normalize(hub.key()).equals(key);

        new AlertDialog.Builder(this)
                .setTitle("Connect to your computer?")
                .setMessage("This phone will share its clipboard and files with the computer that showed this code. " +
                        "Only continue if you just scanned it from your own computer." +
                        (replaces ? "\n\nIt replaces the sync key this phone uses now, so it stops syncing with " +
                                "devices on the old key." : ""))
                .setPositiveButton("Connect", (d, w) -> connect(hub, key, licenseKey, ticket, verifier))
                .setNegativeButton("Cancel", (d, w) -> finish())
                .setOnCancelListener(d -> finish())
                .show();
    }

    private void connect(Hub hub, String key, String licenseKey, String ticket, String verifier) {
        hub.pool.execute(() -> {
            try {
                hub.setKey(key);
                android.content.Context app = getApplicationContext();
                hub.toast("Connecting…");
                unlock(hub, app, licenseKey, ticket, verifier);
                hub.main.post(() -> {
                    hub.toast("Connected to your computer");
                    startActivity(new Intent(this, MainActivity.class)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
                    finish();
                });
            } catch (Exception ex) {
                hub.toast("Could not connect: " + ex.getMessage());
                hub.main.post(this::finish);
            }
        });
    }

    /** Signs in to the computer's account; uses its license key if that did not unlock the app. Blocks. */
    private static void unlock(Hub hub, android.content.Context app, String licenseKey, String ticket, String verifier) {
        if (!ticket.isEmpty() && !Account.signedIn(app)) {
            try {
                Account.pairSignIn(app, ticket, verifier);
                hub.changed();
            } catch (java.io.IOException e) {
                if (licenseKey.isEmpty()) hub.toast("Could not sign in. Show a new code on your computer.");
            }
        }
        if (!Gate.paid(app)) Gate.pairLicense(app, licenseKey);
    }
}
