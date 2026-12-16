package dev.harshal.flowlink;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Pure rules for privacy-preserving analytics (kept free of Android/org.json for unit tests). */
final class AnalyticsRules {
    private AnalyticsRules() { }

    private static final long MAX_ROUNDED_BYTES = 1L << 50;
    private static final long MAX_BACKOFF_MS = 3_600_000L;

    static long roundBytes(long b) {
        if (b <= 0L) return 0L;
        if (b >= MAX_ROUNDED_BYTES) return MAX_ROUNDED_BYTES;
        long v = Math.max(b, 1024L);
        long p = Long.highestOneBit(v);
        return p == v ? p : (p << 1);
    }

    static long backoffMs(int failures, double random0to1) {
        int shift = Math.min(Math.max(failures - 1, 0), 20);
        long base = Math.min(30_000L << shift, MAX_BACKOFF_MS);
        double r = Math.max(0.0, Math.min(1.0, random0to1));
        long jittered = (long) (base * (0.8 + 0.4 * r));
        return Math.min(jittered, MAX_BACKOFF_MS);
    }

    static String clean(String s, String allowedRegexClass, int max) {
        if (s == null || allowedRegexClass == null || max <= 0) return "unknown";
        Pattern p = Pattern.compile(allowedRegexClass);
        Matcher m = p.matcher("");
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            m.reset(s.subSequence(i, i + 1));
            if (m.matches()) sb.append(s.charAt(i));
        }
        String out = sb.toString().trim();
        if (out.length() > max) out = out.substring(0, max);
        return out.isEmpty() ? "unknown" : out;
    }

    static boolean isId(String s) {
        if (s == null || s.isEmpty() || s.length() > 64) return false;
        char c0 = s.charAt(0);
        if (c0 < 'a' || c0 > 'z') return false;
        for (int i = 1; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
            if (!ok) return false;
        }
        return true;
    }
}
