package dev.harshal.flowlink;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.HashSet;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Optional FlowLink account (docs/ACCOUNTS.md, contract v2): email + password or Google. It holds the user's licenses,
 * so a new device only needs a sign-in. Local sync never needs it; Remote does. A Lifetime account unlocks this phone
 * through a signed receipt (docs/LICENSING.md) that works offline; a key activated on this phone keeps working on its own.
 * Network calls block: call them off the main thread. Passwords, codes, tokens and emails are never logged, and no
 * password is stored: only the session token, encrypted with an Android Keystore AES-GCM key when the Keystore works.
 */
final class Account {
    private Account() { }

    private static final long DAY_MS = 24 * 60 * 60 * 1000L;
    private static final String KEY_ALIAS = "flowlink_account_token";
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The server said no; the message is fit to show the user. */
    static final class Refused extends IOException {
        final int status;
        /** The relay's error code ("invalid_credentials", "email_unverified", ...), or "". */
        final String error;

        Refused(int status, String error, String message) {
            super(message);
            this.status = status;
            this.error = error;
        }
    }

    /** One signed-in device, from the sessions list. */
    static final class SessionInfo {
        final String id, device;
        final long createdAt, lastSeen;
        final boolean current;

        SessionInfo(String id, String device, long createdAt, long lastSeen, boolean current) {
            this.id = id;
            this.device = device;
            this.createdAt = createdAt;
            this.lastSeen = lastSeen;
            this.current = current;
        }
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences("account", Context.MODE_PRIVATE);
    }

    private static SharedPreferences pending(Context c) {
        return c.getApplicationContext().getSharedPreferences("account_pending", Context.MODE_PRIVATE);
    }

    // ------------------------------------------------------------------ token at rest

    private static SecretKey tokenKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(KEY_ALIAS)) {
            KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            g.init(new KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).build());
            return g.generateKey();
        }
        return (SecretKey) ks.getKey(KEY_ALIAS, null);
    }

    /**
     * "iv:ciphertext" in base64, or null when the Keystore is unusable. Then putToken keeps a plaintext fallback: the
     * token stays in app-private storage unencrypted, so a broken Keystore weakens protection of a stolen backup/rooted phone.
     */
    private static String seal(String token) {
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, tokenKey());
            byte[] ct = c.doFinal(token.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(c.getIV(), Base64.NO_WRAP) + ":" + Base64.encodeToString(ct, Base64.NO_WRAP);
        } catch (Exception e) {
            return null;
        }
    }

    private static String unseal(String sealed) {
        try {
            int i = sealed.indexOf(':');
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, tokenKey(), new GCMParameterSpec(128, Base64.decode(sealed.substring(0, i), Base64.NO_WRAP)));
            return new String(c.doFinal(Base64.decode(sealed.substring(i + 1), Base64.NO_WRAP)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null; // key lost (restore, new lock screen): signed out
        }
    }

    private static void putToken(SharedPreferences.Editor e, String token) {
        String sealed = seal(token);
        if (sealed != null) e.putString("tokenEnc", sealed).remove("token");
        else e.putString("token", token).remove("tokenEnc");
    }

    /** The session token, or null. Never logged. */
    private static String token(Context c) {
        SharedPreferences p = prefs(c);
        String sealed = p.getString("tokenEnc", null);
        return sealed != null ? unseal(sealed) : p.getString("token", null);
    }

    // ------------------------------------------------------------------ cheap readers

    /** Holds a token that has not expired. */
    static boolean signedIn(Context c) {
        return token(c) != null && millis(prefs(c).getLong("expiresAt", 0)) > System.currentTimeMillis();
    }

    static String email(Context c) {
        return prefs(c).getString("email", "");
    }

    /** The account owns Lifetime and this phone holds a valid receipt for it. Works offline and after the token expires. */
    static boolean lifetime(Context c) {
        SharedPreferences p = prefs(c);
        return p.getBoolean("lifetime", false) && token(c) != null && Licensing.valid(c, p.getString("receipt", null)) != null;
    }

    /** The account has a password (false for a Google-only account). */
    static boolean hasPassword(Context c) {
        return prefs(c).getBoolean("hasPassword", true);
    }

    /** The token for the relay while signed in with Remote, else null. Never logged. */
    static String remoteToken(Context c) {
        return signedIn(c) && prefs(c).getLong("remoteValidUntil", 0) > 0 ? token(c) : null;
    }

    /** Seconds or milliseconds, as milliseconds. */
    static long millis(long t) {
        return t > 0 && t < 100_000_000_000L ? t * 1000 : t;
    }

    // ------------------------------------------------------------------ sign up / in

    /** Creates the account and emails a 6-digit code. Always succeeds the same way for a known email. Blocks. */
    static void signUp(String email, String password) throws IOException {
        call("POST", "/v1/auth/signup", null, json("email", email.trim(), "password", password));
    }

    /** Confirms the signup code and signs in. Blocks. */
    static void verifyEmail(Context c, String email, String code) throws IOException {
        begin(c, call("POST", "/v1/auth/verify-email", null, json("email", email.trim(), "code", code.trim())));
    }

    /** Signs in with email and password. Refused with error "email_unverified" when the code step is still open. Blocks. */
    static void login(Context c, String email, String password) throws IOException {
        JSONObject body = json("email", email.trim(), "password", password, "device", deviceLabel());
        begin(c, call("POST", "/v1/auth/login", null, body));
    }

    /** Emails a reset code (the same answer whether or not the account exists). Blocks. */
    static void forgot(String email) throws IOException {
        call("POST", "/v1/auth/password/forgot", null, json("email", email.trim()));
    }

    /** Sets a new password with the emailed code. Does not sign in. Blocks. */
    static void resetPassword(String email, String code, String newPassword) throws IOException {
        call("POST", "/v1/auth/password/reset", null, json("email", email.trim(), "code", code.trim(), "newPassword", newPassword));
    }

    /** Free-text label for the devices list. */
    private static String deviceLabel() {
        String m = Build.MODEL == null ? "Android" : Build.MODEL.trim();
        if (m.isEmpty()) m = "Android";
        return m.length() > 60 ? m.substring(0, 60) : m;
    }

    /** Stores a Session answer, then reads the account. */
    private static void begin(Context c, JSONObject o) throws IOException {
        String token = o.optString("token", "");
        if (token.isEmpty()) throw new IOException("The FlowLink server sent an unexpected answer.");
        String address = o.optString("email", "");
        boolean saved;
        synchronized (Account.class) {
            SharedPreferences.Editor e = prefs(c).edit().clear().putString("email", address)
                    .putLong("expiresAt", o.optLong("expiresAt", System.currentTimeMillis() + 90 * DAY_MS));
            putToken(e, token);
            saved = e.commit();
        }
        if (!saved) throw new IOException("Signed in, but it could not be saved. Free some storage and try again.");
        refresh(c);
        Hub.get(c).remoteChanged();
    }

    // ------------------------------------------------------------------ Google (PKCE)

    private static String b64url(byte[] b) {
        return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }

    /** Starts Google sign-in: returns the URL to open in the browser. The code verifier waits on the phone. Blocks. */
    static String googleStart(Context c) throws IOException {
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        String verifier = b64url(raw);
        String challenge;
        try {
            challenge = b64url(MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IOException("This phone cannot start Google sign-in.");
        }
        JSONObject o = call("POST", "/v1/auth/google/start", null, json("codeChallenge", challenge, "platform", "android"));
        String url = o.optString("url", "");
        if (!url.startsWith("https://accounts.google.com/") || url.length() > 4096) throw new IOException("The FlowLink server sent an unexpected answer.");
        pending(c).edit().clear().putString("verifier", verifier).putLong("at", System.currentTimeMillis()).commit();
        return url;
    }

    /** True while a Google sign-in this phone started is waiting for its ticket. */
    static boolean googlePending(Context c) {
        SharedPreferences p = pending(c);
        return p.getString("verifier", null) != null && System.currentTimeMillis() - p.getLong("at", 0) < 15 * 60 * 1000L;
    }

    /**
     * Trades the ticket from flowlink://auth for a session. The verifier is dropped only after a good redeem or when it
     * times out (googlePending), so a junk flowlink://auth?ticket= from another app cannot abort the real sign-in. Blocks.
     */
    static void googleRedeem(Context c, String ticket) throws IOException {
        SharedPreferences p = pending(c);
        String verifier = googlePending(c) ? p.getString("verifier", null) : null;
        if (verifier == null) {
            p.edit().clear().commit();
            throw new IOException("That Google sign-in expired. Start it again.");
        }
        begin(c, call("POST", "/v1/auth/google/redeem", null, json("ticket", ticket, "codeVerifier", verifier)));
        p.edit().clear().commit();
    }

    /** Signs in with the one-time ticket in a computer's QR code. Blocks. */
    static void pairSignIn(Context c, String ticket, String verifier) throws IOException {
        begin(c, call("POST", "/v1/auth/google/redeem", null, json("ticket", ticket, "codeVerifier", verifier)));
    }

    /** What to tell the user for a ?error= code on flowlink://auth. */
    static String googleError(String code) {
        return "Google sign-in did not finish. Try again, or use your email and password.";
    }

    // ------------------------------------------------------------------ account

    /** Re-reads the account. False when it could not be asked (offline, server trouble): the cache is kept. Blocks. */
    static boolean refresh(Context c) {
        String token = token(c);
        if (token == null) return false;
        try {
            store(c, token, call("GET", "/v1/account", token, null));
            return true;
        } catch (Refused e) {
            if (e.status == 401) signOut(c); // revoked or expired on the server; key licenses stay
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    /** On app start: refreshes in the background, at most once a day. */
    static void refreshIfDue(Hub hub) {
        SharedPreferences p = prefs(hub.app);
        if (token(hub.app) == null) return;
        long checked = p.getLong("checkedAt", 0), now = System.currentTimeMillis();
        boolean noReceipt = p.getBoolean("lifetime", false) && Licensing.due(hub.app, p.getString("receipt", null));
        if (checked <= now && now - checked < DAY_MS && !noReceipt) return;
        hub.pool.execute(() -> refresh(hub.app));
    }

    /** Changes the password (currentPassword may be empty for a Google-only account). Other devices are signed out. Blocks. */
    static void changePassword(Context c, String current, String next) throws IOException {
        JSONObject body = current == null || current.isEmpty() ? json("newPassword", next) : json("currentPassword", current, "newPassword", next);
        call("POST", "/v1/account/password", authed(c), body);
        refresh(c);
    }

    /** Signed-in devices, newest activity first as the server sorts them. Blocks. */
    static List<SessionInfo> sessions(Context c) throws IOException {
        String answer = request("GET", "/v1/account/sessions", authed(c), null);
        List<SessionInfo> out = new ArrayList<>();
        try {
            String t = answer.trim();
            JSONArray a = t.startsWith("[") ? new JSONArray(t) : new JSONObject(t).optJSONArray("sessions");
            for (int i = 0; a != null && i < a.length(); i++) {
                JSONObject s = a.optJSONObject(i);
                if (s == null) continue;
                out.add(new SessionInfo(s.optString("id"), s.optString("device", ""), millis(s.optLong("createdAt")),
                        millis(s.optLong("lastSeen")), s.optBoolean("current")));
            }
        } catch (org.json.JSONException e) {
            throw new IOException("The FlowLink server sent an unexpected answer.");
        }
        return out;
    }

    /** Signs another device out. Blocks. */
    static void revoke(Context c, String sessionId) throws IOException {
        call("DELETE", "/v1/account/sessions/" + Uri.encode(sessionId), authed(c), null);
    }

    /** Signs out everywhere, this phone included. Blocks. */
    static void signOutEverywhere(Context c) throws IOException {
        call("POST", "/v1/auth/logout-all", authed(c), new JSONObject());
        signOut(c);
    }

    /** Signs this phone out: tells the server (best effort), then forgets the token. Blocks. */
    static void signOutAndRevoke(Context c) {
        String token = token(c);
        if (token != null) {
            if (prefs(c).contains("receipt")) {
                try {
                    call("POST", "/v1/license/release", token, json("device", Licensing.device(c)));
                } catch (IOException ignored) { } // the slot frees itself later
            }
            try {
                call("POST", "/v1/auth/logout", token, new JSONObject());
            } catch (IOException ignored) { } // offline: the token still dies by itself
        }
        signOut(c);
    }

    /** Deletes the account for good. Password accounts send the password; Google-only ones the emailed reset code. Blocks. */
    static void deleteAccount(Context c, String passwordOrCode, boolean isCode) throws IOException {
        call("DELETE", "/v1/account", authed(c), json(isCode ? "code" : "password", passwordOrCode));
        signOut(c);
    }

    private static String authed(Context c) throws IOException {
        String t = token(c);
        if (t == null) throw new Refused(401, "unauthorized", explain(401, "unauthorized", 0));
        return t;
    }

    /**
     * Links a license key (kind "dodo") or a Google Play purchase token (kind "play") to the account, once.
     * Best effort: false on any failure. Blocks.
     */
    static boolean linkLicense(Context c, String kind, String secret) {
        String token = token(c);
        if (token == null || !signedIn(c) || secret == null || secret.isEmpty()) return false;
        String id = Crypto.sha256((kind + "\n" + secret).getBytes(StandardCharsets.UTF_8));
        Set<String> linked = prefs(c).getStringSet("linked", new HashSet<>());
        if (linked.contains(id)) return true;
        try {
            JSONObject o = call("POST", "/v1/account/license", token,
                    json("kind", kind, kind.equals("play") ? "purchaseToken" : "key", secret));
            if (!remember(c, token, id)) return false;
            store(c, token, o);
            return true;
        } catch (IOException e) {
            // invalid / linked_elsewhere are final answers: not asked again on every start.
            if (e instanceof Refused && (((Refused) e).status == 400 || ((Refused) e).status == 409)) remember(c, token, id);
            Hub.get(c).log("Could not add the license to your FlowLink account: " + e.getMessage());
            return false;
        }
    }

    /** Marks a license as handled for this sign-in. False when the account changed meanwhile. */
    private static synchronized boolean remember(Context c, String token, String id) {
        SharedPreferences p = prefs(c);
        if (!token.equals(token(c))) return false;
        Set<String> next = new HashSet<>(p.getStringSet("linked", new HashSet<>()));
        next.add(id);
        p.edit().putStringSet("linked", next).apply();
        return true;
    }

    /** Forgets the account on this phone. A key-activated license is untouched. */
    static void signOut(Context c) {
        synchronized (Account.class) {
            prefs(c).edit().clear().commit();
        }
        Hub.get(c).remoteChanged();
    }

    // ------------------------------------------------------------------ cache

    /** An answer shaped like GET /v1/account. */
    private static void store(Context c, String token, JSONObject o) {
        boolean life = o.has("lifetime") ? o.optBoolean("lifetime", false) : prefs(c).getBoolean("lifetime", false);
        JSONObject remote = o.optJSONObject("remote");
        boolean pw = o.has("hasPassword") ? o.optBoolean("hasPassword", true) : prefs(c).getBoolean("hasPassword", true);
        save(c, token, o.optString("email", ""), life, remote == null ? 0 : Math.max(1, remote.optLong("validUntil", 1)), pw);
    }

    private static void save(Context c, String token, String email, boolean lifetime, long remoteValidUntil, boolean hasPassword) {
        boolean remoteBefore, lifetimeBefore;
        synchronized (Account.class) {
            SharedPreferences p = prefs(c);
            if (!token.equals(token(c))) return; // signed out, or in again, meanwhile
            remoteBefore = remoteToken(c) != null;
            lifetimeBefore = lifetime(c);
            SharedPreferences.Editor e = p.edit().putBoolean("lifetime", lifetime).putLong("remoteValidUntil", remoteValidUntil)
                    .putBoolean("hasPassword", hasPassword).putLong("checkedAt", System.currentTimeMillis());
            if (email != null && !email.isEmpty()) e.putString("email", email);
            e.commit();
        }
        Hub hub = Hub.get(c);
        if ((remoteToken(c) != null) != remoteBefore) hub.remoteChanged();
        else if (lifetime(c) != lifetimeBefore) hub.changed();
        renewReceipt(c, token);
    }

    /** Gets this phone a new receipt when it has none or an old one. Only a clear "no" takes the old one away. Blocks. */
    private static void renewReceipt(Context c, String token) {
        boolean before = lifetime(c);
        String receipt = null;
        if (prefs(c).getBoolean("lifetime", false)) {
            if (!Licensing.due(c, prefs(c).getString("receipt", null))) return;
            try {
                receipt = call("POST", "/v1/account/receipt", token, json("device", Licensing.device(c))).optString("receipt", "");
                if (receipt.isEmpty()) return;
                Licensing.resetSeen(c);
            } catch (Refused e) {
                if (!e.error.equals("license_invalid")) return;
            } catch (IOException e) {
                return;
            }
        }
        synchronized (Account.class) {
            if (!token.equals(token(c))) return;
            SharedPreferences.Editor e = prefs(c).edit();
            if (receipt == null) e.remove("receipt");
            else e.putString("receipt", receipt);
            e.commit();
        }
        if (lifetime(c) != before) Hub.get(c).changed();
    }

    // ------------------------------------------------------------------ http

    private static JSONObject json(String... pairs) {
        JSONObject o = new JSONObject();
        try {
            for (int i = 0; i + 1 < pairs.length; i += 2) o.put(pairs[i], pairs[i + 1]);
        } catch (org.json.JSONException ignored) { } // only thrown for a null name
        return o;
    }

    /** One JSON call whose answer is an object (an empty answer counts as {}). */
    static JSONObject call(String method, String path, String token, JSONObject body) throws IOException {
        String answer = request(method, path, token, body);
        if (answer.trim().isEmpty()) return new JSONObject();
        try {
            return new JSONObject(answer);
        } catch (Exception e) {
            throw new IOException("The FlowLink server sent an unexpected answer.");
        }
    }

    /** One call to the relay Worker; the body of a 2xx answer. Throws Refused for an error answer, IOException when unreachable. */
    private static String request(String method, String path, String token, JSONObject body) throws IOException {
        int code;
        String answer = null;
        try {
            HttpURLConnection con = (HttpURLConnection) new URL(Gate.RELAY_URL + path).openConnection();
            try {
                con.setConnectTimeout(20000);
                con.setReadTimeout(20000);
                con.setInstanceFollowRedirects(false); // never carry the token or the email elsewhere
                con.setRequestMethod(method);
                if (token != null) con.setRequestProperty("Authorization", "Bearer " + token);
                if (body != null) {
                    byte[] data = body.toString().getBytes(StandardCharsets.UTF_8);
                    con.setRequestProperty("Content-Type", "application/json");
                    con.setDoOutput(true);
                    con.setFixedLengthStreamingMode(data.length);
                    try (OutputStream out = con.getOutputStream()) {
                        out.write(data);
                    }
                }
                code = con.getResponseCode();
                try (InputStream in = code / 100 == 2 ? con.getInputStream() : con.getErrorStream()) {
                    if (in != null) answer = new String(Hub.readAll(in, 1 << 16), StandardCharsets.UTF_8);
                }
            } finally {
                con.disconnect();
            }
        } catch (Exception e) {
            throw new IOException("Could not reach the FlowLink server. Check your internet connection.");
        }
        if (code / 100 == 2) return answer == null ? "" : answer;
        JSONObject o = null;
        try {
            if (answer != null) o = new JSONObject(answer);
        } catch (Exception ignored) { }
        String error = o == null ? "" : o.optString("error");
        throw new Refused(code, error, explain(code, error, o == null ? 0 : o.optLong("retryAfter", 0)));
    }

    private static String explain(int status, String error, long retryAfter) {
        switch (error) {
            case "bad_code": return "That code is wrong or has expired. Ask for a new one.";
            case "invalid_credentials": return "Wrong email or password.";
            case "email_unverified": return "Confirm your email first: we sent you a code.";
            case "weak_password": return "Choose a stronger password: at least 10 characters, nothing common or leaked.";
            case "reauth_required": return "Enter your password again to do this.";
            case "locked": return "Too many wrong tries. Try again in " + (retryAfter > 60 ? (retryAfter + 59) / 60 + " minutes." : "a minute.");
            case "rate_limited": return "Too many tries. Wait a few minutes and try again.";
            case "invalid": return "That license was not accepted.";
            case "license_invalid": return "That license key is not valid. Check for typos.";
            case "device_limit": return "This license is already on 5 devices. Remove it from one of them, then try again.";
            case "too_many_releases": return "Devices were removed too often. Try again in a few weeks.";
            case "linked_elsewhere": return "That license already belongs to another FlowLink account.";
            case "unavailable": return "The license could not be checked right now. Try again later.";
            default: break;
        }
        if (status == 429) return "Too many tries. Wait a few minutes and try again.";
        if (status == 401) return "Your sign-in has expired. Sign in again.";
        return "The FlowLink server answered " + status + ". Try again later.";
    }
}
