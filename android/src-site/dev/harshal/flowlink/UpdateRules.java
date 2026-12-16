package dev.harshal.flowlink;

import org.json.JSONObject;

import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Pure validation and comparison rules for the website-flavour Android updater.
 * Kept free of Android framework imports so desktop JVM tests can exercise every rule.
 */
final class UpdateRules {
    private UpdateRules() { }

    static final String HOST = "flowlink.harshal.dev";
    static final String MANIFEST_URL = "https://flowlink.harshal.dev/downloads/latest.json";
    static final int MAX_MANIFEST_BYTES = 256 * 1024;
    static final long MAX_APK_BYTES = 150_000_000L;

    static final class Info {
        final String version;
        final long versionCode;
        final String url;
        final String sha256;
        final long size;
        final String certSha256;
        final String notes;

        Info(String version, long versionCode, String url, String sha256, long size, String certSha256, String notes) {
            this.version = version;
            this.versionCode = versionCode;
            this.url = url;
            this.sha256 = sha256;
            this.size = size;
            this.certSha256 = certSha256;
            this.notes = notes;
        }
    }

    static boolean isNewer(String current, String candidate) {
        long[] cur = parseVersion(current, true);
        long[] cand = parseVersion(candidate, true);
        if (cur == null || cand == null) return false;
        for (int i = 0; i < 3; i++) {
            if (cand[i] != cur[i]) return cand[i] > cur[i];
        }
        return false;
    }

    static boolean newerCode(long installedCode, long candidateCode) {
        return installedCode >= 0 && candidateCode > 0 && candidateCode > installedCode;
    }

    static Info parse(String json) {
        if (json == null || json.length() > MAX_MANIFEST_BYTES) return null;
        if (json.getBytes(StandardCharsets.UTF_8).length > MAX_MANIFEST_BYTES) return null;
        try {
            JSONObject root = new JSONObject(json);
            JSONObject a = root.getJSONObject("android");
            String version = a.getString("version");
            if (parseVersion(version, false) == null) return null;
            long versionCode = a.getLong("versionCode");
            if (versionCode <= 0) return null;
            String url = a.getString("url");
            if (!validDownloadUrl(url)) return null;
            String sha256 = a.getString("sha256").toLowerCase(Locale.ROOT);
            if (!isHex64(sha256)) return null;
            String certSha256 = a.getString("cert_sha256").toLowerCase(Locale.ROOT);
            if (!isHex64(certSha256)) return null;
            long size = a.getLong("size");
            if (size < 1 || size > MAX_APK_BYTES) return null;
            String notes = a.optString("notes", "");
            if (notes.length() > 4000) notes = notes.substring(0, 4000);
            return new Info(version, versionCode, url, sha256, size, certSha256, notes);
        } catch (Exception e) {
            return null;
        }
    }

    static boolean validDownloadUrl(String url) {
        if (url == null || url.isEmpty()) return false;
        try {
            URI uri = new URI(url);
            if (!"https".equals(uri.getScheme())) return false;
            if (!HOST.equals(uri.getHost())) return false;
            if (uri.getRawUserInfo() != null || uri.getPort() != -1 || uri.getRawFragment() != null) return false;
            String path = uri.getRawPath();
            if (path == null || !path.startsWith("/downloads/") || path.length() <= "/downloads/".length()) return false;
            if (path.contains("..")) return false;
            String norm = uri.normalize().getRawPath();
            if (norm == null || !norm.startsWith("/downloads/") || norm.length() <= "/downloads/".length()) return false;

            URL parsed = new URL(url);
            return "https".equals(parsed.getProtocol())
                    && HOST.equals(parsed.getHost())
                    && parsed.getUserInfo() == null
                    && parsed.getPort() == -1
                    && parsed.getPath() != null
                    && parsed.getPath().startsWith("/downloads/");
        } catch (Exception e) {
            return false;
        }
    }

    private static long[] parseVersion(String s, boolean allowLeadingV) {
        if (s == null || s.isEmpty()) return null;
        if (allowLeadingV && (s.charAt(0) == 'v' || s.charAt(0) == 'V')) s = s.substring(1);
        if (!isAsciiVersion(s)) return null;
        String[] parts = s.split("\\.", -1);
        if (parts.length != 3) return null;
        long[] out = new long[3];
        try {
            for (int i = 0; i < 3; i++) {
                out[i] = Long.parseLong(parts[i]);
                if (out[i] < 0) return null;
            }
            return out;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static boolean isAsciiVersion(String s) {
        int dots = 0, run = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '.') {
                if (run == 0) return false;
                dots++;
                run = 0;
            } else if (c >= '0' && c <= '9') {
                run++;
            } else {
                return false;
            }
        }
        return dots == 2 && run > 0;
    }

    private static boolean isHex64(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    static String hex(byte[] b) {
        if (b == null) return "";
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[i * 2] = digits[(b[i] >> 4) & 15];
            out[i * 2 + 1] = digits[b[i] & 15];
        }
        return new String(out);
    }

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    static boolean sameHash(String a, String b) {
        if (a == null || b == null || a.isEmpty() || a.length() != b.length()) return false;
        int diff = 0;
        for (int i = 0; i < a.length(); i++) {
            int va = hexVal(a.charAt(i));
            int vb = hexVal(b.charAt(i));
            diff |= (va ^ vb) | (va & 0x100) | (vb & 0x100);
        }
        return diff == 0;
    }
}
