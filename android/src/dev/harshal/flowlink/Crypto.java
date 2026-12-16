package dev.harshal.flowlink;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Keys derived from the shared sync key. See PROTOCOL.md. */
final class Crypto {
    static final String SALT = "flowlink.v1.salt";
    static final int ITERATIONS = 100000;
    static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    static final SecureRandom RNG = new SecureRandom();

    final byte[] encKey, macKey;
    final String group;

    Crypto(byte[] derived) throws Exception {
        encKey = Arrays.copyOfRange(derived, 0, 32);
        macKey = Arrays.copyOfRange(derived, 32, 64);
        group = hex(MessageDigest.getInstance("SHA-256").digest(macKey)).substring(0, 8);
    }

    static String normalize(String key) {
        return key.replaceAll("[^A-Za-z0-9]", "").toUpperCase(Locale.ROOT);
    }

    static byte[] derive(String key) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(normalize(key).toCharArray(),
                SALT.getBytes(StandardCharsets.UTF_8), ITERATIONS, 512);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    static String generate() {
        return randomKey(12);
    }

    /** 140 random bits: what Remote sync requires (PROTOCOL.md "Remote / relay"). */
    static String generateLong() {
        return randomKey(28);
    }

    private static String randomKey(int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            if (i > 0 && i % 4 == 0) sb.append('-');
            sb.append(ALPHABET.charAt(RNG.nextInt(ALPHABET.length())));
        }
        return sb.toString();
    }

    Mac newMac() throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(macKey, "HmacSHA256"));
        return m;
    }

    /** AES-256-CTR; encryption and decryption are the same operation. */
    Cipher newCtr(byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new IvParameterSpec(iv));
        return c;
    }

    String sign(String text) throws Exception {
        return hex(newMac().doFinal(text.getBytes(StandardCharsets.UTF_8)));
    }

    boolean verify(String text, String sig) {
        try {
            return sig != null && MessageDigest.isEqual(sign(text).getBytes(StandardCharsets.US_ASCII),
                    sig.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII));
        } catch (Exception e) {
            return false;
        }
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    static String sha256(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static String hex(byte[] b) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[i * 2] = digits[(b[i] >> 4) & 15];
            out[i * 2 + 1] = digits[b[i] & 15];
        }
        return new String(out);
    }

    static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++)
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return out;
    }
}
