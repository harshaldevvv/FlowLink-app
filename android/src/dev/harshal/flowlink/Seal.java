package dev.harshal.flowlink;

import org.json.JSONObject;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** The relay's end-to-end envelope and the signed JSON that travels in it. See PROTOCOL.md "Remote / relay". */
final class Seal {
    private static final int MIB = 1 << 20;

    private final Crypto crypto;
    private final byte[] sealKey;
    /** Sent to the relay to prove membership of the group; gives away none of the keys. */
    final String groupSecret;

    Seal(Crypto crypto) throws Exception {
        this.crypto = crypto;
        groupSecret = crypto.sign("flowlink.relay.v1.group");
        sealKey = Crypto.unhex(crypto.sign("flowlink.relay.v1.seal"));
    }

    /** The relay learns a value derived from the key, so only keys in the long generated format may use it. */
    static boolean longKey(String key) {
        String k = Crypto.normalize(key);
        if (k.length() < 26) return false;
        for (int i = 0; i < k.length(); i++) if (Crypto.ALPHABET.indexOf(k.charAt(i)) < 0) return false;
        return true;
    }

    /** Padded length: hides the real size from the relay. */
    static long bucket(long n) {
        if (n <= 512) return 512;
        if (n <= MIB) return Long.highestOneBit(n - 1) << 1;
        return (n + MIB - 1) / MIB * MIB;
    }

    private Cipher ctr(byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sealKey, "AES"), new IvParameterSpec(iv));
        return c;
    }

    byte[] seal(byte[] inner) throws Exception {
        byte[] iv = Crypto.random(16);
        byte[] body = ctr(iv).doFinal(Arrays.copyOf(inner, (int) bucket(inner.length)));
        byte[] out = Arrays.copyOf(iv, 16 + body.length);
        System.arraycopy(body, 0, out, 16, body.length);
        return out;
    }

    /** The padded inner bytes. */
    byte[] unseal(byte[] data, int offset) throws Exception {
        if (data.length - offset < 16) throw new IOException("Short envelope");
        byte[] iv = Arrays.copyOfRange(data, offset, offset + 16);
        return ctr(iv).doFinal(data, offset + 16, data.length - offset - 16);
    }

    /** Streaming seal: writes the iv now, encrypts what is written, pad() tops it up to the bucket. */
    final class Output extends OutputStream {
        private final OutputStream out;
        private final Cipher cipher;
        private long written;

        Output(OutputStream out) throws Exception {
            this.out = out;
            byte[] iv = Crypto.random(16);
            cipher = ctr(iv);
            out.write(iv);
        }

        @Override public void write(int b) throws IOException { write(new byte[]{(byte) b}, 0, 1); }

        @Override public void write(byte[] b, int off, int len) throws IOException {
            byte[] ct = cipher.update(b, off, len);
            if (ct != null) out.write(ct);
            written += len;
        }

        @Override public void flush() throws IOException { out.flush(); }

        void pad() throws IOException {
            byte[] zero = new byte[1 << 16];
            for (long left = bucket(written) - written; left > 0; left -= Math.min(left, zero.length))
                write(zero, 0, (int) Math.min(left, zero.length));
            try {
                byte[] tail = cipher.doFinal();
                if (tail != null) out.write(tail);
            } catch (java.security.GeneralSecurityException e) {
                throw new IOException(e);
            }
            flush();
        }
    }

    /** Streaming unseal. */
    InputStream open(InputStream in) throws Exception {
        byte[] iv = new byte[16];
        for (int n = 0; n < iv.length; ) {
            int r = in.read(iv, n, iv.length - n);
            if (r < 0) throw new IOException("Short envelope");
            n += r;
        }
        Cipher cipher = ctr(iv);
        return new InputStream() {
            @Override public int read() throws IOException {
                byte[] one = new byte[1];
                return read(one, 0, 1) < 0 ? -1 : one[0] & 255;
            }

            @Override public int read(byte[] b, int off, int len) throws IOException {
                if (len == 0) return 0;
                byte[] ct = new byte[Math.min(len, 1 << 16)];
                int n;
                do {
                    n = in.read(ct);
                    if (n < 0) return -1;
                    byte[] pt = n == 0 ? null : cipher.update(ct, 0, n);
                    if (pt != null && pt.length > 0) {
                        System.arraycopy(pt, 0, b, off, pt.length);
                        return pt.length;
                    }
                } while (true);
            }
        };
    }

    // ------------------------------------------------------------------ device ids

    static byte[] idBytes(String uuid) {
        UUID u = UUID.fromString(uuid);
        return ByteBuffer.allocate(16).putLong(u.getMostSignificantBits()).putLong(u.getLeastSignificantBits()).array();
    }

    static String id(byte[] data) {
        ByteBuffer b = ByteBuffer.wrap(data, 0, 16);
        return new UUID(b.getLong(), b.getLong()).toString();
    }

    // ------------------------------------------------------------------ signed JSON

    JSONObject hello(String kind, String id, String name, String platform) throws Exception {
        long ts = System.currentTimeMillis();
        return new JSONObject().put("app", "flowlink").put("v", 1).put("kind", kind).put("id", id)
                .put("name", name).put("platform", platform).put("port", 0).put("ts", ts).put("group", crypto.group)
                .put("sig", crypto.sign("hello|" + kind + "|" + id + "|" + name + "|" + platform + "|0|" + ts));
    }

    boolean validHello(JSONObject o) {
        try {
            return crypto.verify("hello|" + o.getString("kind") + "|" + o.getString("id") + "|" + o.getString("name") + "|"
                    + o.getString("platform") + "|" + o.getLong("port") + "|" + o.getLong("ts"), o.optString("sig", null));
        } catch (Exception e) {
            return false;
        }
    }

    JSONObject ack(String iv, boolean ok) throws Exception {
        return new JSONObject().put("kind", "ack").put("iv", iv).put("ok", ok)
                .put("sig", crypto.sign("ack|" + iv + "|" + (ok ? "1" : "0")));
    }

    boolean validAck(JSONObject o) {
        return crypto.verify("ack|" + o.optString("iv") + "|" + (o.optBoolean("ok") ? "1" : "0"), o.optString("sig", null));
    }

    byte[] seal(JSONObject o) throws Exception {
        return seal(o.toString().getBytes(StandardCharsets.UTF_8));
    }

    /** JSON inner: everything up to the zero padding. */
    static JSONObject json(byte[] padded) throws Exception {
        int end = padded.length;
        while (end > 0 && padded[end - 1] == 0) end--;
        return new JSONObject(new String(padded, 0, end, StandardCharsets.UTF_8));
    }
}
