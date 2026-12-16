package dev.harshal.flowlink;

import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** This phone's side of the license receipts: checking them and asking our server for them. */
final class Licensing {
    private Licensing() { }

    /** This phone as the server sees it: a hash, never the raw id. A copied app data folder fails on another phone. */
    static String device(Context c) {
        String id = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ANDROID_ID);
        return Crypto.sha256(("flowlink-device-v1:" + id).getBytes(StandardCharsets.UTF_8));
    }

    /** The receipt if it unlocks this phone right now, else null. */
    static Receipt valid(Context c, String receipt) {
        Receipt r = Receipt.verify(receipt, Gate.LICENSE_PUBKEY, device(c));
        if (r == null) return null;
        SharedPreferences p = c.getApplicationContext().getSharedPreferences("license", Context.MODE_PRIVATE);
        long now = System.currentTimeMillis(), seen = p.getLong("receipt_seen", 0);
        if (now > seen + 3_600_000L) p.edit().putLong("receipt_seen", now).apply();
        return r.validAt(now, seen) ? r : null;
    }

    /** Whether to ask the server for a new one. */
    static boolean due(Context c, String receipt) {
        Receipt r = Receipt.verify(receipt, Gate.LICENSE_PUBKEY, device(c));
        long now = System.currentTimeMillis();
        long seen = c.getApplicationContext().getSharedPreferences("license", Context.MODE_PRIVATE).getLong("receipt_seen", 0);
        return r == null || r.dueAt(now) || !r.validAt(now, seen);
    }

    /**
     * Gets a receipt for a license key: {receipt, plan, licenseId or "", email or ""}. Throws Account.Refused with
     * error "license_invalid" only when the key is really no good. Blocks.
     */
    static String[] activate(Context c, String key) throws IOException {
        if (Gate.LICENSE_PUBKEY.isEmpty())
            throw new IOException("This build is not set up for activation yet. Please download the official release.");
        JSONObject o = Account.call("POST", "/v1/license/activate", null, body(c, key));
        String receipt = o.optString("receipt", "");
        if (Receipt.verify(receipt, Gate.LICENSE_PUBKEY, device(c)) == null)
            throw new IOException("The license server's answer could not be verified. Update FlowLink and try again.");
        resetSeen(c);
        return new String[]{receipt, o.optString("plan", ""), o.optString("licenseId", ""), o.optString("email", "")};
    }

    /** A receipt fresh from the server corrects a clock that once ran far ahead. */
    static void resetSeen(Context c) {
        c.getApplicationContext().getSharedPreferences("license", Context.MODE_PRIVATE).edit().remove("receipt_seen").apply();
    }

    /** Frees this phone's slot on the license. Blocks. */
    static void release(Context c, String key) throws IOException {
        Account.call("POST", "/v1/license/release", null, body(c, key));
    }

    private static JSONObject body(Context c, String key) {
        try {
            return new JSONObject().put("kind", "dodo").put("key", key).put("device", device(c));
        } catch (JSONException e) {
            throw new IllegalStateException(e); // only thrown for a null name
        }
    }
}
