package dev.harshal.flowlink;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Opt-in analytics, contract in docs/ANALYTICS.md. Until the user accepts: no install id, nothing sent.
 * Never log bodies or exceptions here.
 */
final class Analytics {
    static final String BASE_URL = "https://flowlink-analytics.harshal.dev";
    static final int CONSENT_VERSION = 1;
    static final int MAX_QUEUE = 1000;
    static final int MAX_BATCH = 50;

    private static final int FLUSH_AT = 20;
    private static final int MAX_BODY = 64 * 1024;
    private static final long MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000;
    private static final long SESSION_IDLE_MS = 30L * 60 * 1000;

    /** Guards the stored state. Never held during network I/O. */
    private static final Object LOCK = new Object();
    private static final ScheduledExecutorService IO = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "analytics");
        t.setDaemon(true);
        return t;
    });

    private static volatile int generation; // bumped on decline: older work is thrown away
    private static boolean initialised;     // guarded by LOCK
    // touched on the IO thread only
    private static boolean timer;
    private static int failures;
    private static long nextTry;
    private static String sessionId;
    private static long lastEventAt;

    private Analytics() { }

    private interface Task {
        void run() throws Exception;
    }

    static void init(Context c) {
        try {
            Context app = c.getApplicationContext();
            synchronized (LOCK) {
                if (initialised) return;
                ((Application) app).registerActivityLifecycleCallbacks(new Lifecycle(app));
                initialised = true;
            }
            io(() -> {
                SharedPreferences p = prefs(app);
                if (p.getInt("consent", 0) == 1 || p.contains("pending")) startTimer(app);
            });
        } catch (Throwable ignored) { }
    }

    static boolean decided(Context c) {
        try {
            SharedPreferences p = prefs(c);
            return p.getInt("consent", 0) != 0 && p.getInt("consent_version", 0) == CONSENT_VERSION;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean enabled(Context c) {
        try {
            SharedPreferences p = prefs(c);
            return p.getInt("consent", 0) == 1 && p.getInt("consent_version", 0) == CONSENT_VERSION;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static void accept(Context c, String source) {
        try {
            Context app = c.getApplicationContext();
            String from = source(source);
            synchronized (LOCK) {
                SharedPreferences p = prefs(app);
                long now = System.currentTimeMillis();
                SharedPreferences.Editor e = p.edit().putInt("consent", 1).putInt("consent_version", CONSENT_VERSION)
                        .putString("source", from).putLong("accepted_at", now);
                String id = p.getString("install_id", null);
                if (id == null) {
                    id = UUID.randomUUID().toString();
                    e.putString("install_id", id).remove("attempted");
                }
                e.putString("pending", consentBody(id, "in", from, now)).apply();
            }
            io(() -> {
                failures = 0;
                nextTry = 0;
                startTimer(app);
            });
            emit(app, "consent_change", new JSONObject().put("state", "in").put("source", from));
            io(() -> flush(app));
        } catch (Throwable ignored) { }
    }

    static void decline(Context c, String source) {
        try {
            Context app = c.getApplicationContext();
            synchronized (LOCK) {
                SharedPreferences p = prefs(app);
                generation++;
                SharedPreferences.Editor e = p.edit().putInt("consent", -1).putInt("consent_version", CONSENT_VERSION)
                        .remove("queue").remove("email").remove("license_id")
                        .remove("purchase_store").remove("purchase_id")
                        .remove("source").remove("accepted_at");
                String id = p.getString("install_id", null);
                if (id != null && p.getBoolean("attempted", false)) {
                    // the server may know this id: tell it, keep the id until it answers 200
                    e.putString("pending", consentBody(id, "out", source(source), System.currentTimeMillis()));
                } else {
                    e.remove("pending").remove("install_id").remove("attempted");
                }
                e.commit(); // a withdrawal must survive the process dying
            }
            io(() -> {
                failures = 0;
                nextTry = 0;
                if (prefs(app).contains("pending")) {
                    startTimer(app);
                    flush(app);
                }
            });
        } catch (Throwable ignored) { }
    }

    static String installId(Context c) {
        try {
            synchronized (LOCK) {
                return enabled(c) ? prefs(c).getString("install_id", "") : "";
            }
        } catch (Throwable ignored) {
            return "";
        }
    }

    static void screen(Context c, String screen) {
        if (AnalyticsRules.isId(screen)) event(c, "screen_view", "screen", screen);
    }

    static void click(Context c, String elementId, String screen) {
        if (!AnalyticsRules.isId(elementId) || screen != null && !AnalyticsRules.isId(screen)) return;
        event(c, "click", "element_id", elementId, "screen", screen);
    }

    static void answer(Context c, String questionId, List<String> answers) {
        try {
            if (!AnalyticsRules.isId(questionId) || answers == null || answers.isEmpty()) return;
            JSONArray all = new JSONArray();
            for (String a : answers) {
                if (!AnalyticsRules.isId(a)) return;
                if (all.length() < 20) all.put(a);
            }
            emit(c, "onboarding_answer", new JSONObject().put("question_id", questionId)
                    .put("answer", all.length() == 1 ? all.get(0) : all));
        } catch (Throwable ignored) { }
    }

    static void feature(Context c, String feature) {
        if (AnalyticsRules.isId(feature)) event(c, "feature_used", "feature", feature);
    }

    static void transfer(Context c, String kind, String direction, boolean relay, boolean ok, long bytes) {
        try {
            if (!("clipboard_text".equals(kind) || "clipboard_image".equals(kind) || "file".equals(kind))) return;
            if (!("send".equals(direction) || "receive".equals(direction))) return;
            JSONObject props = new JSONObject().put("kind", kind).put("direction", direction)
                    .put("route", relay ? "remote" : "lan").put("result", ok ? "ok" : "fail").put("count", 1);
            // the exact size stays on the phone; it is rounded when the request is built
            emit(c, "transfer", props, Math.max(0, Math.min(bytes, 1L << 50)));
        } catch (Throwable ignored) { }
    }

    static void error(Context c, String code, String component) {
        if (!AnalyticsRules.isId(code) || component != null && !AnalyticsRules.isId(component)) return;
        event(c, "error", "code", code, "component", component);
    }

    static void paywallView(Context c, String source) {
        if (source != null && !AnalyticsRules.isId(source)) return;
        event(c, "paywall_view", "source", source);
    }

    static void trialStart(Context c) {
        event(c, "trial_start");
    }

    static void purchase(Context c, String plan, String store) {
        if (!("lifetime".equals(plan) || "remote_monthly".equals(plan) || "remote_yearly".equals(plan))) return;
        if (!isStore(store)) return;
        event(c, "purchase", "plan", plan, "store", store);
    }

    static void identify(Context c, String email, String licenseId, String purchaseStore, String purchaseId) {
        try {
            synchronized (LOCK) {
                SharedPreferences p = prefs(c);
                if (p.getInt("consent", 0) == -1) return;
                SharedPreferences.Editor e = p.edit();
                if (isEmail(email)) e.putString("email", email);
                if (isLicenseId(licenseId)) e.putString("license_id", licenseId);
                if (isStore(purchaseStore) && isPurchaseId(purchaseId)) {
                    e.putString("purchase_store", purchaseStore).putString("purchase_id", purchaseId);
                }
                e.apply();
            }
        } catch (Throwable ignored) { }
    }

    /** Key/value pairs; a null value is left out. */
    private static void event(Context c, String name, String... pairs) {
        try {
            JSONObject props = new JSONObject();
            for (int i = 0; i < pairs.length; i += 2) props.putOpt(pairs[i], pairs[i + 1]);
            emit(c, name, props);
        } catch (Throwable ignored) { }
    }

    private static void emit(Context c, String name, JSONObject props) {
        emit(c, name, props, -1);
    }

    /** bytes >= 0 marks a transfer, which is summed into an unsent one where possible. */
    private static void emit(Context c, String name, JSONObject props, long bytes) {
        try {
            int gen = generation;
            Context app = c.getApplicationContext();
            if (!enabled(app)) return;
            String eventId = UUID.randomUUID().toString();
            long ts = System.currentTimeMillis();
            io(() -> {
                if (sessionId == null || ts - lastEventAt > SESSION_IDLE_MS) sessionId = UUID.randomUUID().toString();
                lastEventAt = ts;
                int size;
                synchronized (LOCK) {
                    if (gen != generation || !enabled(app)) return;
                    SharedPreferences p = prefs(app);
                    JSONArray q = queue(p);
                    if (bytes < 0 || !merge(q, props, bytes)) {
                        JSONObject e = new JSONObject().put("event_id", eventId).put("name", name)
                                .put("ts", ts).put("session_id", sessionId).put("props", props);
                        if (bytes >= 0) e.put("_bytes", bytes);
                        q.put(e);
                    }
                    prune(q);
                    p.edit().putString("queue", q.toString()).apply();
                    size = q.length();
                }
                startTimer(app);
                if (size >= FLUSH_AT) flush(app);
            });
        } catch (Throwable ignored) { }
    }

    private static boolean merge(JSONArray q, JSONObject props, long bytes) throws JSONException {
        for (int i = q.length() - 1; i >= 0; i--) {
            JSONObject e = q.getJSONObject(i);
            if (!"transfer".equals(e.optString("name")) || e.optBoolean("_sent")
                    || !sessionId.equals(e.optString("session_id"))) continue;
            JSONObject old = e.getJSONObject("props");
            if (!old.getString("kind").equals(props.getString("kind"))
                    || !old.getString("direction").equals(props.getString("direction"))
                    || !old.getString("route").equals(props.getString("route"))
                    || !old.getString("result").equals(props.getString("result"))
                    || old.getInt("count") >= 100000) continue;
            old.put("count", old.getInt("count") + 1);
            e.put("_bytes", Math.min(e.optLong("_bytes") + bytes, 1L << 50));
            return true;
        }
        return false;
    }

    private static void startTimer(Context app) {
        if (timer) return;
        timer = true;
        IO.scheduleWithFixedDelay(() -> {
            try {
                flush(app);
            } catch (Throwable ignored) { } // a throw would cancel the schedule
        }, 60, 60, TimeUnit.SECONDS);
    }

    /** IO thread only. */
    private static void flush(Context app) throws Exception {
        if (SystemClock.elapsedRealtime() < nextTry) return;
        SharedPreferences p = prefs(app);
        String pending;
        boolean in = false;
        synchronized (LOCK) {
            pending = p.getString("pending", null);
            if (pending != null) {
                in = "in".equals(new JSONObject(pending).optString("state"));
                if (in) {
                    // saved before the call, so a later withdrawal is always reported
                    if (!enabled(app) || !p.edit().putBoolean("attempted", true).commit()) return;
                }
            }
        }
        if (pending != null) {
            Reply r = post("/v1/consent", pending);
            if (r.code != 200) {
                backOff(r.retryAfterMs);
                return;
            }
            synchronized (LOCK) {
                if (!pending.equals(p.getString("pending", null))) return; // the user changed their mind meanwhile
                SharedPreferences.Editor e = p.edit().remove("pending");
                if (!in) e.remove("install_id").remove("attempted");
                e.apply();
            }
            // an opt-in alone does not reset the backoff, or a repeating 409 would never slow down
            if (!in) {
                failures = 0;
                return;
            }
        }
        while (true) {
            int gen;
            String body = null;
            Set<String> ids = new HashSet<>();
            synchronized (LOCK) {
                String id = p.getString("install_id", null);
                if (!enabled(app) || p.contains("pending") || id == null) return;
                gen = generation;
                JSONArray q = queue(p);
                prune(q);
                if (q.length() == 0) {
                    p.edit().remove("queue").apply();
                    return;
                }
                JSONObject envelope = envelope(app, p, id);
                int n = Math.min(MAX_BATCH, q.length());
                for (; n > 0; n--) {
                    JSONArray events = new JSONArray();
                    for (int i = 0; i < n; i++) events.put(wire(q.getJSONObject(i)));
                    body = envelope.put("events", events).toString();
                    if (body.getBytes(StandardCharsets.UTF_8).length <= MAX_BODY) break;
                }
                if (n == 0) { // one event too big to ever send
                    q.remove(0);
                    p.edit().putString("queue", q.toString()).apply();
                    continue;
                }
                for (int i = 0; i < n; i++) {
                    JSONObject e = q.getJSONObject(i).put("_sent", true);
                    ids.add(e.getString("event_id"));
                }
                p.edit().putString("queue", q.toString()).apply();
            }
            if (gen != generation) return;
            Reply r = post("/v1/events", body);
            if (r.code == 200 || r.code == 400 || r.code == 403 || r.code == 413 || r.code == 415) {
                synchronized (LOCK) {
                    JSONArray q = queue(p);
                    for (int i = q.length() - 1; i >= 0; i--) {
                        if (ids.contains(q.getJSONObject(i).optString("event_id"))) q.remove(i);
                    }
                    if (gen == generation) p.edit().putString("queue", q.toString()).apply();
                }
                if (r.code != 200) return;
                failures = 0;
                continue;
            }
            if (r.code == 409) {
                synchronized (LOCK) {
                    // only for a user who accepted the current consent text
                    if (gen != generation || !enabled(app)) return;
                    p.edit().putString("pending", consentBody(p.getString("install_id", null), "in",
                            p.getString("source", "settings"), p.getLong("accepted_at", 0))).apply();
                }
            }
            backOff(r.retryAfterMs);
            return;
        }
    }

    private static void backOff(long retryAfterMs) {
        if (failures < 30) failures++;
        long wait = Math.max(AnalyticsRules.backoffMs(failures, Math.random()), retryAfterMs);
        nextTry = SystemClock.elapsedRealtime() + wait;
    }

    private static final class Reply {
        int code = -1; // -1: no answer
        long retryAfterMs;
    }

    private static Reply post(String path, String body) {
        Reply reply = new Reply();
        HttpURLConnection h = null;
        try {
            byte[] data = body.getBytes(StandardCharsets.UTF_8);
            h = (HttpURLConnection) new URL(BASE_URL + path).openConnection();
            h.setConnectTimeout(20000);
            h.setReadTimeout(20000);
            h.setInstanceFollowRedirects(false);
            h.setRequestMethod("POST");
            h.setRequestProperty("Content-Type", "application/json");
            h.setDoOutput(true);
            h.setFixedLengthStreamingMode(data.length);
            try (OutputStream out = h.getOutputStream()) {
                out.write(data);
            }
            reply.code = h.getResponseCode();
            String after = h.getHeaderField("Retry-After");
            if (after != null) reply.retryAfterMs = Math.max(0, Math.min(Long.parseLong(after.trim()), 86400)) * 1000;
        } catch (IOException | RuntimeException ignored) {
            // no network, or a Retry-After that is a date: the normal backoff applies
        } finally {
            if (h != null) h.disconnect();
        }
        return reply;
    }

    private static JSONObject envelope(Context app, SharedPreferences p, String installId) throws Exception {
        String version = app.getPackageManager().getPackageInfo(app.getPackageName(), 0).versionName;
        JSONObject o = new JSONObject()
                .put("install_id", installId)
                .put("platform", "android")
                .put("app_version", AnalyticsRules.clean(version, "[0-9A-Za-z.+_-]", 32))
                .put("os", AnalyticsRules.clean("Android " + Build.VERSION.RELEASE, "[A-Za-z0-9 ._()-]", 48))
                .put("device_model", AnalyticsRules.clean(Build.MODEL, "[A-Za-z0-9 ._()+,-]", 64))
                .put("consent_version", CONSENT_VERSION);
        String licenseId = p.getString("license_id", null);
        if (isLicenseId(licenseId)) o.put("license_id", licenseId);
        String email = p.getString("email", null);
        if (isEmail(email)) o.put("email", email);
        String store = p.getString("purchase_store", null);
        String purchase = p.getString("purchase_id", null);
        if (isStore(store) && isPurchaseId(purchase)) {
            o.put("purchase", new JSONObject().put("store", store).put("id", purchase));
        }
        return o;
    }

    /** The stored event without its "_" fields, byte sizes rounded. */
    private static JSONObject wire(JSONObject stored) throws JSONException {
        JSONObject o = new JSONObject(stored.toString());
        if (o.has("_bytes")) {
            o.getJSONObject("props").put("bytes", AnalyticsRules.roundBytes(o.getLong("_bytes")));
        }
        for (Iterator<String> keys = o.keys(); keys.hasNext(); ) {
            if (keys.next().startsWith("_")) keys.remove();
        }
        return o;
    }

    private static JSONArray queue(SharedPreferences p) {
        try {
            return new JSONArray(p.getString("queue", "[]"));
        } catch (JSONException e) {
            return new JSONArray();
        }
    }

    private static void prune(JSONArray q) {
        long oldest = System.currentTimeMillis() - MAX_AGE_MS;
        for (int i = q.length() - 1; i >= 0; i--) {
            JSONObject e = q.optJSONObject(i);
            if (e == null || e.optLong("ts") < oldest) q.remove(i);
        }
        while (q.length() > MAX_QUEUE) q.remove(0);
    }

    private static String consentBody(String installId, String state, String source, long ts) throws JSONException {
        return new JSONObject().put("install_id", installId).put("state", state)
                .put("consent_version", CONSENT_VERSION).put("platform", "android")
                .put("source", source).put("ts", ts).toString();
    }

    private static String source(String s) {
        return "onboarding".equals(s) ? "onboarding" : "settings";
    }

    private static boolean isStore(String s) {
        return "dodo".equals(s) || "play".equals(s);
    }

    private static boolean isEmail(String s) {
        return s != null && s.length() <= 254 && s.contains("@");
    }

    private static boolean isLicenseId(String s) {
        return s != null && s.matches("[A-Za-z0-9_-]{1,128}");
    }

    private static boolean isPurchaseId(String s) {
        return s != null && s.matches("[A-Za-z0-9_.-]{1,128}");
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences("analytics", Context.MODE_PRIVATE);
    }

    private static void io(Task task) {
        IO.execute(() -> {
            try {
                task.run();
            } catch (Throwable ignored) { }
        });
    }

    private static final class Lifecycle implements Application.ActivityLifecycleCallbacks {
        private final Context app;
        private int started;

        Lifecycle(Context app) {
            this.app = app;
        }

        @Override public void onActivityStarted(Activity a) {
            started++;
        }

        @Override public void onActivityStopped(Activity a) {
            if (started > 0) started--;
            if (started == 0 && !a.isChangingConfigurations()) io(() -> flush(app));
        }

        @Override public void onActivityCreated(Activity a, Bundle b) { }
        @Override public void onActivityResumed(Activity a) { }
        @Override public void onActivityPaused(Activity a) { }
        @Override public void onActivitySaveInstanceState(Activity a, Bundle b) { }
        @Override public void onActivityDestroyed(Activity a) { }
    }
}
