package dev.harshal.flowlink;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The shared receipt vectors (tests/vectors/license-receipt.json). */
public class ReceiptTest {
    private static String json;

    private static String field(String name) {
        Matcher m = Pattern.compile("\"" + name + "\": \"?([^\",\\s}]+)").matcher(json);
        if (!m.find()) throw new AssertionError("missing " + name);
        return m.group(1);
    }

    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    public static void main(String[] args) throws Exception {
        json = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
        String key = field("publicKey"), device = field("device"), good = field("lifetime");
        long iat = Long.parseLong(field("iat")), exp = Long.parseLong(field("exp")), day = 86_400_000L;

        Receipt r = Receipt.verify(good, key, device);
        check(r != null && r.plan.equals("lifetime") && r.issuedAt == iat && r.expiresAt == exp, "a good receipt verifies");
        Receipt sub = Receipt.verify(field("remote"), key, device);
        check("remote".equals(sub.plan), "remote plan");
        check(!sub.dueAt(sub.issuedAt + day / 2) && sub.dueAt(sub.issuedAt + day), "a subscription is checked daily");
        check(Receipt.verify(good, key, "cd".repeat(32)) == null, "copied to another phone");
        check(Receipt.verify(field("tampered"), key, device) == null, "edited");
        check(Receipt.verify(good, "", device) == null, "no public key");
        for (String junk : new String[]{null, "", ".", "abc.def", "!!.!!"}) check(Receipt.verify(junk, key, device) == null, "junk");
        check(r.validAt(exp - 1, 0), "30 days of grace");
        check(!r.validAt(exp, 0), "expires");
        check(!r.validAt(iat, exp), "clock turned back");
        check(!r.validAt(iat, iat + 3 * day), "a clock set back needs the server");
        check(!r.dueAt(iat + 29 * day), "not due yet");
        check(r.dueAt(iat + 30 * day), "due after 30 days");
        System.out.println("receipt ok");
    }
}
