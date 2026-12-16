package dev.harshal.flowlink;

import android.content.Context;
import android.content.SharedPreferences;

/** App-side 14-day trial timer; starts only when the user taps "Start free trial". */
final class Trial {
    private Trial() { }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences("license", Context.MODE_PRIVATE);
    }

    static boolean started(Context c) {
        return prefs(c).contains("first_run");
    }

    static synchronized void start(Context c) {
        SharedPreferences p = prefs(c);
        if (p.contains("first_run")) return;
        long now = System.currentTimeMillis();
        p.edit().putLong("first_run", now).putLong("last_seen", now).commit();
    }

    /** When the trial started, 0 if it has not. */
    static long startedAt(Context c) {
        return prefs(c).getLong("first_run", 0);
    }

    /** A connected device's trial started at `start`: they all share the earliest one. */
    static synchronized boolean join(Context c, long start) {
        long now = System.currentTimeMillis();
        if (start <= 0 || start > now + 3_600_000L) return false;
        start = Math.min(start, now);
        SharedPreferences p = prefs(c);
        if (p.contains("first_run") && start >= p.getLong("first_run", 0)) return false;
        p.edit().putLong("first_run", start).putLong("last_seen", Math.max(now, p.getLong("last_seen", 0))).commit();
        return true;
    }

    static synchronized int daysLeft(Context c) {
        SharedPreferences p = prefs(c);
        if (!p.contains("first_run")) return 0;
        long now = System.currentTimeMillis();
        long first = p.getLong("first_run", 0), last = p.getLong("last_seen", 0);
        if (now > last + 3_600_000L) {
            p.edit().putLong("last_seen", now).apply();
        }
        return License.daysLeft(first, last, now);
    }
}
