package dev.harshal.flowlink;

import org.json.JSONObject;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;

/**
 * A license receipt signed by our server (docs/LICENSING.md). Kept free of Android classes so
 * tests/run.ps1 can check it. Same rules as desktop/core/src/license.rs.
 */
final class Receipt {
    private static final long DAY_MS = 86_400_000L;
    private static final long RECHECK_MS = 30 * DAY_MS;

    final String plan;
    final long issuedAt, expiresAt;

    private Receipt(String plan, long issuedAt, long expiresAt) {
        this.plan = plan;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
    }

    /** The receipt's content if our server signed it for this device, else null. Expiry is the caller's business. */
    static Receipt verify(String receipt, String publicKey, String device) {
        if (receipt == null || publicKey.isEmpty()) return null;
        try {
            int dot = receipt.indexOf('.');
            if (dot < 0) return null;
            String body = receipt.substring(0, dot);
            Base64.Decoder b64 = Base64.getUrlDecoder();
            PublicKey key = KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(new BigInteger(1, b64.decode(publicKey)), BigInteger.valueOf(65537)));
            Signature s = Signature.getInstance("SHA256withRSA");
            s.initVerify(key);
            s.update(body.getBytes(StandardCharsets.US_ASCII));
            if (!s.verify(b64.decode(receipt.substring(dot + 1)))) return null;
            JSONObject p = new JSONObject(new String(b64.decode(body), StandardCharsets.UTF_8));
            if (p.getLong("v") != 1 || !p.getString("dev").equals(device)) return null;
            String plan = p.getString("plan");
            if (!plan.equals("lifetime") && !plan.equals("remote")) return null;
            return new Receipt(plan, p.getLong("iat"), p.getLong("exp"));
        } catch (Exception e) {
            return null;
        }
    }

    /** Still unlocks. A clock set back by more than a day would freeze the expiry, so that locks too. */
    boolean validAt(long now, long lastSeen) {
        return now + DAY_MS >= lastSeen && Math.max(Math.max(now, lastSeen), issuedAt) < expiresAt;
    }

    /** Old enough (or odd enough) to ask for a new one. */
    boolean dueAt(long now) {
        long age = now - issuedAt;
        // A subscription (trial included) is checked daily, Lifetime every 30 days.
        return age >= (plan.equals("remote") ? DAY_MS : RECHECK_MS) || age < -DAY_MS;
    }
}
