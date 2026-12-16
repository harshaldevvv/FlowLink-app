package dev.harshal.flowlink;

import org.json.JSONObject;

import java.util.Objects;

public class UpdateRulesTest {
    private static final String SHA_A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String SHA_B = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private static final String VALID_URL = "https://flowlink.harshal.dev/downloads/1.0.2/FlowLink-1.0.2-android.apk";

    private static int failed;

    private static void eq(String what, Object got, Object want) {
        if (!Objects.equals(got, want)) {
            failed++;
            System.out.println("FAIL " + what + ": got " + got + ", expected " + want);
        }
    }

    private static String manifest(String version, long code, String url, String sha, long size, String cert, String notes) {
        JSONObject a = new JSONObject()
                .put("version", version)
                .put("versionCode", code)
                .put("url", url)
                .put("sha256", sha)
                .put("size", size)
                .put("cert_sha256", cert);
        if (notes != null) a.put("notes", notes);
        return new JSONObject().put("android", a).toString();
    }

    public static void main(String[] args) {
        // version compare
        eq("patch newer", UpdateRules.isNewer("1.0.0", "1.0.1"), true);
        eq("patch older", UpdateRules.isNewer("1.0.1", "1.0.0"), false);
        eq("multi-digit patch", UpdateRules.isNewer("1.0.9", "1.0.10"), true);
        eq("multi-digit patch reverse", UpdateRules.isNewer("1.0.10", "1.0.9"), false);
        eq("minor newer", UpdateRules.isNewer("1.0.9", "1.1.0"), true);
        eq("major newer", UpdateRules.isNewer("1.9.9", "2.0.0"), true);
        eq("equal versions", UpdateRules.isNewer("1.0.1", "1.0.1"), false);
        eq("v-prefix both", UpdateRules.isNewer("v1.0.0", "v1.0.1"), true);
        eq("v-prefix current", UpdateRules.isNewer("v1.0.0", "1.0.1"), true);
        eq("V-prefix candidate", UpdateRules.isNewer("1.0.0", "V1.0.1"), true);
        eq("v-prefix equal", UpdateRules.isNewer("v1.0.1", "1.0.1"), false);
        for (String bad : new String[]{null, "", "v", "abc", "1.0", "1.0.1.2", "1.0.1-rc1", "-1.0.0", "1..1", "vv1.0.1"}) {
            eq("garbage candidate: " + bad, UpdateRules.isNewer("1.0.0", bad), false);
            eq("garbage current: " + bad, UpdateRules.isNewer(bad, "1.0.1"), false);
        }

        // versionCode compare
        eq("code newer", UpdateRules.newerCode(2, 3), true);
        eq("code equal", UpdateRules.newerCode(2, 2), false);
        eq("code older", UpdateRules.newerCode(2, 1), false);
        eq("code zero", UpdateRules.newerCode(0, 0), false);
        eq("code negative", UpdateRules.newerCode(-1, 2), false);

        // parse valid
        UpdateRules.Info ok = UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 12_345_678L, SHA_B, "Faster sync"));
        eq("valid not null", ok != null, true);
        if (ok != null) {
            eq("valid version", ok.version, "1.0.2");
            eq("valid code", ok.versionCode, 3L);
            eq("valid url", ok.url, VALID_URL);
            eq("valid sha", ok.sha256, SHA_A);
            eq("valid size", ok.size, 12_345_678L);
            eq("valid cert", ok.certSha256, SHA_B);
            eq("valid notes", ok.notes, "Faster sync");
        }
        eq("valid without notes", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 1L, SHA_B, null)) != null, true);
        eq("valid max size", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 150_000_000L, SHA_B, "")) != null, true);

        // parse uppercase sha256 / cert_sha256 ok (normalized to lowercase)
        UpdateRules.Info upper = UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A.toUpperCase(), 4096L, SHA_B.toUpperCase(), ""));
        eq("uppercase hashes accepted", upper != null, true);
        if (upper != null) {
            eq("uppercase sha normalized", upper.sha256, SHA_A);
            eq("uppercase cert normalized", upper.certSha256, SHA_B);
        }

        // parse rejects invalid URLs
        eq("rejects http", UpdateRules.parse(manifest("1.0.2", 3,
                "http://flowlink.harshal.dev/downloads/1.0.2/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);
        eq("rejects other host", UpdateRules.parse(manifest("1.0.2", 3,
                "https://evil.example.com/downloads/1.0.2/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);
        eq("rejects lookalike host", UpdateRules.parse(manifest("1.0.2", 3,
                "https://flowlink.harshal.dev.evil.com/downloads/1.0.2/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);
        eq("rejects non-downloads path", UpdateRules.parse(manifest("1.0.2", 3,
                "https://flowlink.harshal.dev/other/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);
        eq("rejects path traversal", UpdateRules.parse(manifest("1.0.2", 3,
                "https://flowlink.harshal.dev/downloads/../other/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);
        eq("rejects custom port", UpdateRules.parse(manifest("1.0.2", 3,
                "https://flowlink.harshal.dev:8443/downloads/1.0.2/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);
        eq("rejects userinfo", UpdateRules.parse(manifest("1.0.2", 3,
                "https://user@flowlink.harshal.dev/downloads/1.0.2/FlowLink.apk", SHA_A, 1024L, SHA_B, "")), null);

        // parse rejects bad hashes, sizes, versionCode, version, missing block, oversized body
        eq("sha256 short", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A.substring(1), 1024L, SHA_B, "")), null);
        eq("sha256 long", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A + "0", 1024L, SHA_B, "")), null);
        eq("sha256 non-hex", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, "g" + SHA_A.substring(1), 1024L, SHA_B, "")), null);
        eq("cert_sha256 short", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 1024L, SHA_B.substring(1), "")), null);
        eq("cert_sha256 non-hex", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 1024L, "z" + SHA_B.substring(1), "")), null);
        eq("size 0", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 0L, SHA_B, "")), null);
        eq("size negative", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, -10L, SHA_B, "")), null);
        eq("size too big", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 150_000_001L, SHA_B, "")), null);
        eq("versionCode 0", UpdateRules.parse(manifest("1.0.2", 0, VALID_URL, SHA_A, 1024L, SHA_B, "")), null);
        eq("versionCode negative", UpdateRules.parse(manifest("1.0.2", -1, VALID_URL, SHA_A, 1024L, SHA_B, "")), null);
        eq("manifest version with v", UpdateRules.parse(manifest("v1.0.2", 3, VALID_URL, SHA_A, 1024L, SHA_B, "")), null);
        eq("manifest version invalid", UpdateRules.parse(manifest("1.0", 3, VALID_URL, SHA_A, 1024L, SHA_B, "")), null);
        eq("missing android block", UpdateRules.parse("{\"windows\":{\"version\":\"1.0.2\"}}"), null);
        eq("empty object", UpdateRules.parse("{}"), null);
        eq("malformed json", UpdateRules.parse("not json"), null);
        eq("null json", UpdateRules.parse(null), null);

        String hugeNotes = new String(new char[256 * 1024]).replace('\0', 'x');
        eq("oversized body", UpdateRules.parse(manifest("1.0.2", 3, VALID_URL, SHA_A, 1024L, SHA_B, hugeNotes)), null);

        // hex and constant-time sameHash
        eq("hex encoding", UpdateRules.hex(new byte[]{0x00, 0x0f, (byte) 0xa5, (byte) 0xff}), "000fa5ff");
        eq("hex empty", UpdateRules.hex(new byte[0]), "");
        eq("sameHash exact", UpdateRules.sameHash(SHA_A, SHA_A), true);
        eq("sameHash case-insensitive", UpdateRules.sameHash(SHA_A, SHA_A.toUpperCase()), true);
        eq("sameHash mixed case", UpdateRules.sameHash("deadBEEF", "DEADbeef"), true);
        eq("sameHash different", UpdateRules.sameHash(SHA_A, SHA_B), false);
        eq("sameHash last bit", UpdateRules.sameHash("000fa5ff", "000fa5fe"), false);
        eq("sameHash length mismatch", UpdateRules.sameHash("000fa5ff", "000fa5"), false);
        eq("sameHash non-hex", UpdateRules.sameHash("zzzzzzzz", "zzzzzzzz"), false);
        eq("sameHash empty", UpdateRules.sameHash("", ""), false);
        eq("sameHash null", UpdateRules.sameHash(null, SHA_A), false);

        if (failed > 0) {
            System.out.println("UpdateRulesTest: " + failed + " failed");
            System.exit(1);
        }
        System.out.println("UpdateRulesTest ok");
    }
}
